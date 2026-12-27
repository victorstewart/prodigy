#pragma once

// Keeps a copy of every cluster record and provider credential in a 1Password
// vault, so losing a Mac loses no cluster and another Mac can take over. The
// local registry stays the working copy. This file moves records to and from
// 1Password through its official CLI, `op`, and never lets one Mothership
// silently overwrite what another stored:
//
//   - each item carries a digest, and the last item version seen is remembered;
//   - an item changed elsewhere since then is a named conflict, never replaced
//     without being asked;
//   - an item is deleted only after its cluster or credential was removed.
//
// Secrets reach `op` on standard input, never as arguments. 1Password asks the
// user to approve access; Mothership holds no 1Password password or key.

#include <prodigy/child.process.signal.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.provider.credentials.h>
#include <services/base64.h>
#include <simdjson.h>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

struct MothershipSecretRecord {
  std::string key; // cluster/<uuid> or credential/<name>
  std::string title;
  std::string digest;
  std::string bytes; // the registry record
  std::vector<std::pair<std::string, std::string>> plain, concealed; // for a person reading the item

  ~MothershipSecretRecord() { clear(); }
  MothershipSecretRecord() = default;
  MothershipSecretRecord(const MothershipSecretRecord&) = default;
  MothershipSecretRecord(MothershipSecretRecord&&) = default;
  MothershipSecretRecord& operator=(const MothershipSecretRecord&) = default;
  MothershipSecretRecord& operator=(MothershipSecretRecord&&) = default;

  void clear(void)
  {
    OPENSSL_cleanse(bytes.data(), bytes.size());
    for (auto& [label, value] : concealed) OPENSSL_cleanse(value.data(), value.size());
  }
};

// Runs a program without a shell and feeds it `input`.
static inline bool mothershipRunSecretTool(const std::vector<std::string>& arguments, const std::string& input, std::string& output,
                                           std::string& failure, int timeoutSeconds = 120)
{
  output.clear();
  std::vector<char *> argv;
  for (const std::string& argument : arguments) argv.push_back(const_cast<char *>(argument.c_str()));
  argv.push_back(nullptr);
  int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1};
  auto closeAll = [&]() {
    for (int *pair : {in, out, err})
      for (int index = 0; index < 2; ++index)
        if (pair[index] >= 0) { ::close(pair[index]); pair[index] = -1; }
  };
  if (::pipe(in) != 0 || ::pipe(out) != 0 || ::pipe(err) != 0)
  {
    closeAll();
    failure = "cannot start 1Password CLI";
    return false;
  }
  const pid_t child = ::fork();
  if (child == 0)
  {
    ::dup2(in[0], 0);
    ::dup2(out[1], 1);
    ::dup2(err[1], 2);
    for (int descriptor = 3; descriptor < 1024; ++descriptor) ::close(descriptor);
    sigset_t none;
    sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, nullptr);
    ::signal(SIGPIPE, SIG_DFL);
    ::execvp(argv[0], argv.data());
    ::_exit(127);
  }
  if (child < 0)
  {
    closeAll();
    failure = "cannot start 1Password CLI";
    return false;
  }
  ::close(in[0]); in[0] = -1;
  ::close(out[1]); out[1] = -1;
  ::close(err[1]); err[1] = -1;
  for (int descriptor : {in[1], out[0], err[0]}) ::fcntl(descriptor, F_SETFL, ::fcntl(descriptor, F_GETFL) | O_NONBLOCK);

  // Writing to a child that already exited must not end Mothership.
  sigset_t pipeSignal, previousMask;
  sigemptyset(&pipeSignal);
  sigaddset(&pipeSignal, SIGPIPE);
  ::pthread_sigmask(SIG_BLOCK, &pipeSignal, &previousMask);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
  std::string errors;
  size_t written = 0;
  bool timedOut = false, oversized = false;
  if (input.empty()) { ::close(in[1]); in[1] = -1; }
  while (out[0] >= 0 || err[0] >= 0)
  {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    if (left <= 0) { timedOut = true; break; }
    struct pollfd polls[3] = {{in[1], POLLOUT, 0}, {out[0], POLLIN, 0}, {err[0], POLLIN, 0}};
    if (::poll(polls, 3, int(std::min<int64_t>(left, 1000))) < 0 && errno != EINTR) break;
    if (in[1] >= 0 && polls[0].revents)
    {
      const ssize_t count = ::write(in[1], input.data() + written, input.size() - written);
      if (count > 0) written += size_t(count);
      if (written == input.size() || (count < 0 && errno != EAGAIN && errno != EINTR)) { ::close(in[1]); in[1] = -1; }
    }
    for (auto [descriptor, target, index] : {std::tuple {&out[0], &output, 1}, std::tuple {&err[0], &errors, 2}})
    {
      if (*descriptor < 0 || polls[index].revents == 0) continue;
      char buffer[16384];
      const ssize_t count = ::read(*descriptor, buffer, sizeof(buffer));
      if (count > 0)
      {
        if (target->size() + size_t(count) > 32u << 20) { oversized = true; break; }
        target->append(buffer, size_t(count));
      }
      else if (count == 0 || (errno != EAGAIN && errno != EINTR)) { ::close(*descriptor); *descriptor = -1; }
      OPENSSL_cleanse(buffer, sizeof(buffer));
    }
    if (oversized) break;
  }
  closeAll();
  if (timedOut || oversized) (void)prodigySignalProcess(child, SIGKILL);
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  sigset_t pending;
  if (::sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) && !sigismember(&previousMask, SIGPIPE))
  {
    int taken = 0;
    ::sigwait(&pipeSignal, &taken);
  }
  ::pthread_sigmask(SIG_SETMASK, &previousMask, nullptr);

  if (timedOut) failure = "1Password did not answer in time; unlock it and approve the request";
  else if (oversized) failure = "1Password answered with too much data";
  else if (WIFEXITED(status) && WEXITSTATUS(status) == 127) failure = "the 1Password CLI (op) is not installed";
  else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return true;
  else
  {
    failure = "1Password: " + errors.substr(0, errors.find('\n')).substr(0, 300);
  }
  OPENSSL_cleanse(output.data(), output.size());
  output.clear();
  return false;
}

class MothershipSecretStore {
public:

  using Runner = std::function<bool(const std::vector<std::string>&, const std::string&, std::string&, std::string&)>;

  struct Entry {
    std::string id, digest;
    uint64_t version = 0;
    bool deleting = false; // removed here, not yet deleted in 1Password
  };

  struct Outcome {
    std::string key, action, failure; // action: created, updated, adopted, unchanged, deleted, restored
  };

  std::string vault, account;
  std::map<std::string, Entry> entries;
  int64_t retryAfterMs = 0; // automatic copies wait this long after a failure

private:

  std::string path;
  Runner run;
  int lock = -1;

  struct Remote {
    std::string id;
    uint64_t version = 0;
  };

  static void appendJSON(std::string& out, std::string_view value)
  {
    out += '"';
    for (const char byte : value)
    {
      const unsigned char code = static_cast<unsigned char>(byte);
      if (byte == '"' || byte == '\\') { out += '\\'; out += byte; }
      else if (code < 0x20)
      {
        char escaped[8];
        std::snprintf(escaped, sizeof(escaped), "\\u%04x", code);
        out += escaped;
      }
      else out += byte;
    }
    out += '"';
  }

  std::vector<std::string> command(std::initializer_list<std::string> arguments) const
  {
    std::vector<std::string> full = {"op"};
    full.insert(full.end(), arguments);
    if (!account.empty()) { full.push_back("--account"); full.push_back(account); }
    return full;
  }

  bool call(std::initializer_list<std::string> arguments, const std::string& input, std::string& output, std::string& failure) const
  {
    return run(command(arguments), input, output, failure);
  }

  static bool parseItem(const std::string& json, std::string& id, uint64_t& version, std::string& digest, std::string& bytes, std::string *key = nullptr)
  {
    simdjson::dom::parser parser;
    simdjson::dom::element item;
    std::string_view text;
    if (parser.parse(json).get(item) || item["id"].get(text)) return false;
    id = text;
    if (item["version"].get(version)) return false;
    digest.clear();
    bytes.clear();
    simdjson::dom::array fields;
    if (item["fields"].get(fields)) return true;
    for (simdjson::dom::element field : fields)
    {
      std::string_view label, value;
      if (field["label"].get(label) || field["value"].get(value)) continue;
      if (label == "digest") digest = value;
      else if (label == "record key" && key) *key = value;
      else if (label == "record")
      {
        String decoded;
        if (!Base64::decode(reinterpret_cast<const uint8_t *>(value.data()), value.size(), decoded)) return false;
        bytes.assign(reinterpret_cast<const char *>(decoded.data()), decoded.size());
        OPENSSL_cleanse(decoded.data(), decoded.size());
      }
    }
    return true;
  }

  // Every item this vault holds for Prodigy, by record key.
  bool list(std::map<std::string, Remote>& remotes, std::string& failure) const
  {
    remotes.clear();
    std::string output;
    if (!call({"item", "list", "--vault", vault, "--tags", "prodigy", "--format", "json"}, {}, output, failure)) return false;
    if (output.find_first_not_of(" \r\n\t") == std::string::npos) return true;
    simdjson::dom::parser parser;
    simdjson::dom::array items;
    if (parser.parse(output).get(items))
    {
      failure = "1Password answered with an unreadable item list";
      return false;
    }
    constexpr std::string_view prefix = "prodigy/";
    for (simdjson::dom::element item : items)
    {
      std::string_view id;
      Remote remote;
      simdjson::dom::array tags;
      if (item["id"].get(id) || item["version"].get(remote.version) || item["tags"].get(tags)) continue;
      remote.id = id;
      for (simdjson::dom::element tag : tags)
      {
        std::string_view name;
        if (tag.get(name) || !name.starts_with(prefix)) continue;
        if (!remotes.emplace(std::string(name.substr(prefix.size())), remote).second)
        {
          failure = "1Password holds two items for " + std::string(name.substr(prefix.size())) + "; delete the wrong one";
          return false;
        }
      }
    }
    return true;
  }

  bool fetch(const std::string& id, uint64_t& version, std::string& digest, std::string& bytes, std::string *key, std::string& failure) const
  {
    std::string output, foundID;
    if (!call({"item", "get", id, "--vault", vault, "--reveal", "--format", "json"}, {}, output, failure)) return false;
    const bool ok = parseItem(output, foundID, version, digest, bytes, key) && foundID == id;
    OPENSSL_cleanse(output.data(), output.size());
    if (!ok) failure = "1Password answered with an unreadable item";
    return ok;
  }

  static std::string itemJSON(const MothershipSecretRecord& record)
  {
    std::string json = "{\"title\":";
    appendJSON(json, record.title);
    json += ",\"category\":\"SECURE_NOTE\",\"tags\":[\"prodigy\",";
    appendJSON(json, "prodigy/" + record.key);
    json += "],\"fields\":[{\"id\":\"notesPlain\",\"type\":\"STRING\",\"purpose\":\"NOTES\",\"label\":\"notesPlain\",\"value\":"
            "\"Kept by Prodigy Mothership. Mothership restores from it and deletes it with the cluster or credential. Do not edit.\"}";
    uint32_t index = 0;
    auto field = [&](const char *type, const std::string& label, std::string_view value) {
      json += ",{\"id\":\"prodigy" + std::to_string(index++) + "\",\"type\":\"" + type + "\",\"label\":";
      appendJSON(json, label);
      json += ",\"value\":";
      appendJSON(json, value);
      json += '}';
    };
    for (const auto& [label, value] : record.plain) field("STRING", label, value);
    for (const auto& [label, value] : record.concealed) field("CONCEALED", label, value);
    field("STRING", "record key", record.key);
    field("STRING", "digest", record.digest);
    String encoded;
    Base64::encodePadded(reinterpret_cast<const uint8_t *>(record.bytes.data()), record.bytes.size(), encoded);
    field("CONCEALED", "record", std::string_view(reinterpret_cast<const char *>(encoded.data()), encoded.size()));
    OPENSSL_cleanse(encoded.data(), encoded.size());
    json += "]}";
    return json;
  }

  bool store(const MothershipSecretRecord& record, const std::string& existingID, std::string& failure)
  {
    std::string json = itemJSON(record), output, id, digest, bytes;
    uint64_t version = 0;
    const bool ok = existingID.empty() ? call({"item", "create", "-", "--vault", vault, "--format", "json"}, json, output, failure)
                                       : call({"item", "edit", existingID, "--vault", vault, "--format", "json"}, json, output, failure);
    OPENSSL_cleanse(json.data(), json.size());
    bool parsed = ok && parseItem(output, id, version, digest, bytes);
    OPENSSL_cleanse(output.data(), output.size());
    OPENSSL_cleanse(bytes.data(), bytes.size());
    if (!ok) return false;
    if (!parsed)
    {
      failure = "1Password did not confirm the stored item";
      return false;
    }
    // Trust the vault's copy, not the write's answer.
    std::string kept;
    parsed = fetch(id, version, digest, kept, nullptr, failure);
    const bool matches = parsed && digest == record.digest && kept == record.bytes;
    OPENSSL_cleanse(kept.data(), kept.size());
    if (!matches)
    {
      if (parsed) failure = "1Password returned a different item than Mothership stored";
      return false;
    }
    entries[record.key] = {id, record.digest, version, false};
    return save(failure);
  }

  bool readState(std::string& failure)
  {
    entries.clear();
    std::unique_ptr<FILE, int (*)(FILE *)> file(std::fopen(path.c_str(), "rb"), std::fclose);
    if (!file)
    {
      failure = "1Password is not set up; run configureSecretStore";
      return false;
    }
    std::string json;
    char buffer[4096];
    for (size_t got = 0; (got = std::fread(buffer, 1, sizeof(buffer), file.get())) > 0;) json.append(buffer, got);
    simdjson::dom::parser parser;
    simdjson::dom::element state;
    simdjson::dom::object items;
    std::string_view text;
    bool ok = !parser.parse(json).get(state) && !state["vault"].get(text);
    if (ok)
    {
      vault = text;
      if (!state["account"].get(text)) account = text;
      ok = !state["retryAfterMs"].get(retryAfterMs) && !state["items"].get(items);
    }
    if (ok)
      for (auto item : items)
      {
        Entry entry;
        std::string_view id, digest;
        if (item.value["id"].get(id) || item.value["digest"].get(digest) || item.value["version"].get(entry.version) ||
            item.value["deleting"].get(entry.deleting)) { ok = false; break; }
        entry.id = id;
        entry.digest = digest;
        entries.emplace(std::string(item.key), std::move(entry));
      }
    if (!ok) failure = "cannot read " + path;
    return ok;
  }

public:

  explicit MothershipSecretStore(std::string statePath = defaultPath(), Runner runner = [](const auto& arguments, const auto& input, auto& output, auto& failure) {
    return mothershipRunSecretTool(arguments, input, output, failure);
  }) : path(std::move(statePath)), run(std::move(runner)) {}
  ~MothershipSecretStore() { if (lock >= 0) ::close(lock); }
  MothershipSecretStore(const MothershipSecretStore&) = delete;
  MothershipSecretStore& operator=(const MothershipSecretStore&) = delete;

  static std::string defaultPath(void)
  {
    if (const char *root = ::getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); root && root[0]) return std::string(root) + "/secret_store.json";
    if (const char *home = ::getenv("HOME"); home && home[0]) return std::string(home) + "/.prodigy/mothership/secret_store.json";
    return "/tmp/prodigy-mothership/secret_store.json";
  }

  bool configured(void) const { return ::access(path.c_str(), F_OK) == 0; }

  // One command at a time uses the state file.
  bool open(std::string& failure)
  {
    if (lock < 0) lock = ::open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || ::flock(lock, LOCK_EX) != 0)
    {
      failure = "cannot lock " + path;
      return false;
    }
    return readState(failure);
  }

  bool save(std::string& failure) const
  {
    std::string json = "{\"vault\":";
    appendJSON(json, vault);
    json += ",\"account\":";
    appendJSON(json, account);
    json += ",\"retryAfterMs\":" + std::to_string(retryAfterMs) + ",\"items\":{";
    bool first = true;
    for (const auto& [key, entry] : entries)
    {
      if (!first) json += ',';
      first = false;
      appendJSON(json, key);
      json += ":{\"id\":";
      appendJSON(json, entry.id);
      json += ",\"digest\":";
      appendJSON(json, entry.digest);
      json += ",\"version\":" + std::to_string(entry.version) + ",\"deleting\":" + (entry.deleting ? "true}" : "false}");
    }
    json += "}}\n";
    const std::string temporary = path + ".new";
    const int file = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    const bool written = file >= 0 && ::write(file, json.data(), json.size()) == ssize_t(json.size()) && ::fsync(file) == 0;
    if (file >= 0) ::close(file);
    if (!written || ::rename(temporary.c_str(), path.c_str()) != 0)
    {
      ::unlink(temporary.c_str());
      failure = "cannot write " + path;
      return false;
    }
    return true;
  }

  // Chooses the vault, creating it if the account has none by that name.
  bool configure(const std::string& vaultName, const std::string& accountName, bool& createdVault, std::string& failure)
  {
    createdVault = false;
    for (size_t slash = path.find('/', 1); slash != std::string::npos; slash = path.find('/', slash + 1))
      ::mkdir(path.substr(0, slash).c_str(), 0700);
    if (configured())
    {
      if (!open(failure)) return false;
    }
    else if ((lock = ::open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)) < 0 || ::flock(lock, LOCK_EX) != 0)
    {
      failure = "cannot lock " + path;
      return false;
    }
    account = accountName;
    std::string output;
    if (!call({"vault", "list", "--format", "json"}, {}, output, failure)) return false;
    simdjson::dom::parser parser;
    simdjson::dom::array vaults;
    std::string found;
    if (output.find_first_not_of(" \r\n\t") != std::string::npos && !parser.parse(output).get(vaults))
      for (simdjson::dom::element candidate : vaults)
      {
        std::string_view id, name;
        if (candidate["id"].get(id) || candidate["name"].get(name)) continue;
        if (name != vaultName && id != vaultName) continue;
        if (!found.empty())
        {
          failure = "1Password has two vaults named " + vaultName + "; pass the vault's ID";
          return false;
        }
        found = id;
      }
    if (found.empty())
    {
      std::string_view id;
      simdjson::dom::element created;
      if (!call({"vault", "create", vaultName, "--format", "json"}, {}, output, failure)) return false;
      if (parser.parse(output).get(created) || created["id"].get(id))
      {
        failure = "1Password did not confirm the new vault";
        return false;
      }
      found = id;
      createdVault = true;
    }
    if (vault != found) entries.clear();
    vault = found;
    retryAfterMs = 0;
    return save(failure);
  }

  bool stale(const MothershipSecretRecord& record) const
  {
    const auto known = entries.find(record.key);
    return known == entries.end() || known->second.deleting || known->second.digest != record.digest;
  }

  // Copies changed records to 1Password and finishes outstanding deletions.
  // Answers false if any record could not be copied; outcomes name each.
  bool push(const std::vector<MothershipSecretRecord>& records, const std::string& replaceKey, std::vector<Outcome>& outcomes, std::string& failure)
  {
    bool needed = !replaceKey.empty();
    for (const auto& record : records) needed = needed || stale(record);
    for (const auto& [key, entry] : entries) needed = needed || entry.deleting;
    if (!needed) return true;
    std::map<std::string, Remote> remotes;
    if (!list(remotes, failure)) return false;

    bool complete = true;
    std::vector<std::string> deleting;
    for (const auto& [key, entry] : entries)
      if (entry.deleting) deleting.push_back(key);
    for (const std::string& key : deleting)
    {
      Entry& entry = entries[key];
      const auto remote = remotes.find(key);
      const bool stays = remote != remotes.end() && remote->second.id == entry.id &&
                         std::any_of(records.begin(), records.end(), [&](const auto& record) { return record.key == key && record.digest == entry.digest; });
      if (stays)
      {
        entry.deleting = false; // the removal did not happen
        if (!save(failure)) return false;
        continue;
      }
      Outcome outcome = {key, "deleted", {}};
      bool kept = false;
      if (!erase(key, remotes, kept, outcome.failure)) complete = false;
      else if (kept) outcome.action = "kept";
      else remotes.erase(key); // a record created again since then needs a new item
      outcomes.push_back(std::move(outcome));
    }
    for (const auto& record : records)
    {
      const bool replace = record.key == replaceKey;
      if (!replace && !stale(record)) continue;
      Outcome outcome = {record.key, "updated", {}};
      const auto remote = remotes.find(record.key);
      const auto known = entries.find(record.key);
      if (remote == remotes.end())
      {
        outcome.action = "created";
        if (known != entries.end() && !replace)
          outcome.failure = "its 1Password item was deleted elsewhere; use syncSecretStore --replace to store it again";
        else (void)store(record, {}, outcome.failure);
      }
      else if (!replace && (known == entries.end() || known->second.id != remote->second.id || known->second.version != remote->second.version))
      {
        uint64_t version = 0;
        std::string digest, bytes;
        if (fetch(remote->second.id, version, digest, bytes, nullptr, outcome.failure))
        {
          if (digest == record.digest && bytes.size() > 0)
          {
            outcome.action = "adopted";
            entries[record.key] = {remote->second.id, digest, version, false};
            (void)save(outcome.failure);
          }
          else if (known != entries.end() && known->second.id == remote->second.id && digest == known->second.digest)
            (void)store(record, remote->second.id, outcome.failure); // only its title or notes changed
          else
            outcome.failure = "1Password holds a different copy, stored by another Mothership; use restoreSecretStore to take it or syncSecretStore --replace to keep this one";
        }
        OPENSSL_cleanse(bytes.data(), bytes.size());
      }
      else (void)store(record, remote->second.id, outcome.failure);
      if (!outcome.failure.empty()) complete = false;
      outcomes.push_back(std::move(outcome));
    }
    if (!complete)
      for (const auto& outcome : outcomes)
        if (!outcome.failure.empty()) { failure = outcome.key + ": " + outcome.failure; break; }
    return complete;
  }

  // Removes a cluster or credential, which `removeRecord` does, and then its
  // item, now or at the next sync if 1Password cannot be reached. `kept`
  // answers that the item is another Mothership's copy, which stays.
  bool remove(const std::string& key, const std::function<bool()>& removeRecord, bool& kept, std::string& failure)
  {
    kept = false;
    std::map<std::string, Remote> remotes;
    // Durable first, so that the next command deletes the item if this one
    // stops at any point below. If the record is still there then, that
    // command keeps the item.
    const bool existed = entries.contains(key);
    entries[key].deleting = true;
    const bool marked = save(failure);
    if (removeRecord() == false)
    {
      // The record can be gone although its removal was not confirmed, so a
      // known item stays marked until a sync has read the registry.
      failure = "the record was not removed";
      if (existed) return false;
      entries.erase(key);
      std::string ignored;
      (void)save(ignored);
      return false;
    }
    if (!marked || !list(remotes, failure)) return false;
    return erase(key, remotes, kept, failure);
  }

  // Hands every selected item to `import` unless this Mac's own copy changed.
  // `local` answers this Mac's digest for a key, or empty.
  bool restore(const std::string& onlyKey, bool replace, const std::function<std::string(const std::string&)>& local,
               const std::function<bool(const std::string& key, const std::string& bytes, std::string& failure)>& import,
               std::vector<Outcome>& outcomes, std::string& failure)
  {
    std::map<std::string, Remote> remotes;
    if (!list(remotes, failure)) return false;
    if (!onlyKey.empty() && !remotes.contains(onlyKey))
    {
      failure = "1Password holds no item for " + onlyKey;
      return false;
    }
    bool complete = true;
    // Credentials first: a cluster names the ones it uses.
    std::vector<std::string> order;
    for (const bool clusters : {false, true})
      for (const auto& [key, remote] : remotes)
        if (key.starts_with("cluster/") == clusters && (onlyKey.empty() || key == onlyKey)) order.push_back(key);
    for (const std::string& key : order)
    {
      Outcome outcome = {key, "restored", {}};
      uint64_t version = 0;
      std::string digest, bytes, storedKey;
      if (fetch(remotes[key].id, version, digest, bytes, &storedKey, outcome.failure))
      {
        const std::string current = local(key);
        const auto known = entries.find(key);
        if (storedKey != key || digest.empty() || bytes.empty()) outcome.failure = "its 1Password item is incomplete";
        else if (current == digest) outcome.action = "unchanged";
        else if (!current.empty() && !replace && (known == entries.end() || known->second.digest != current))
          outcome.failure = "this Mothership's copy has changes 1Password lacks; pass --replace to discard them";
        else if (import(key, bytes, outcome.failure) && local(key) != digest)
          outcome.failure = "the restored record does not match its digest";
        if (outcome.failure.empty())
        {
          entries[key] = {remotes[key].id, digest, version, false};
          (void)save(outcome.failure);
        }
      }
      OPENSSL_cleanse(bytes.data(), bytes.size());
      if (!outcome.failure.empty())
      {
        complete = false;
        if (failure.empty()) failure = key + ": " + outcome.failure;
      }
      outcomes.push_back(std::move(outcome));
    }
    return complete;
  }

private:

  // Deletes only the copy this Mothership stored or took: another one sharing
  // the vault may hold a different record under the same key, and this item can
  // be its only backup.
  bool erase(const std::string& key, const std::map<std::string, Remote>& remotes, bool& kept, std::string& failure)
  {
    if (const auto remote = remotes.find(key); remote != remotes.end())
    {
      const auto known = entries.find(key);
      bool ours = known != entries.end() && known->second.id == remote->second.id;
      if (ours && known->second.version != remote->second.version)
      {
        // Editing the title or notes also makes a new version.
        uint64_t version = 0;
        std::string digest, bytes;
        const bool fetched = fetch(remote->second.id, version, digest, bytes, nullptr, failure);
        OPENSSL_cleanse(bytes.data(), bytes.size());
        if (!fetched) return false;
        ours = digest == known->second.digest;
      }
      std::string output;
      if (ours && !call({"item", "delete", remote->second.id, "--vault", vault}, {}, output, failure)) return false;
      kept = !ours;
    }
    entries.erase(key);
    return save(failure);
  }
};

static inline std::string mothershipSecretText(const String& value)
{
  return std::string(reinterpret_cast<const char *>(value.data()), value.size());
}

static inline std::string mothershipClusterSecretKey(uint128_t clusterUUID)
{
  String text;
  text.assignItoh(clusterUUID);
  return "cluster/" + mothershipSecretText(text);
}

static inline bool mothershipSecretDigest(const String& bytes, std::string& digest)
{
  String hex, failure;
  if (!prodigyComputeSHA256Hex(bytes, hex, &failure)) return false;
  digest = mothershipSecretText(hex);
  return true;
}

// Reports refresh a cluster's record constantly. Only its settings, keys and
// machine addresses decide whether 1Password needs a new copy.
static inline bool mothershipClusterSecretRecord(const MothershipProdigyCluster& cluster, MothershipSecretRecord& record)
{
  record = {};
  record.key = mothershipClusterSecretKey(cluster.clusterUUID);
  record.title = "Prodigy cluster " + mothershipSecretText(cluster.name);
  String bytes, stable;
  MothershipClusterRegistry::serializeClusterRecord(cluster, bytes);
  record.bytes = mothershipSecretText(bytes);

  MothershipProdigyCluster identity = cluster;
  identity.lastRefreshMs = 0;
  identity.lastRefreshFailure.clear();
  std::vector<std::string> members;
  for (const ClusterMachine& machine : cluster.topology.machines)
  {
    String uuid;
    uuid.assignItoh(machine.uuid);
    members.push_back(mothershipSecretText(uuid) + " " + mothershipSecretText(machine.ssh.address));
  }
  std::sort(members.begin(), members.end());
  identity.topology = {};
  MothershipClusterRegistry::serializeClusterRecord(identity, stable);
  for (const std::string& member : members)
  {
    stable.append('\n');
    stable.append(reinterpret_cast<const uint8_t *>(member.data()), member.size());
  }
  const bool ok = cluster.clusterUUID != 0 && mothershipSecretDigest(stable, record.digest);
  OPENSSL_cleanse(bytes.data(), bytes.size());
  OPENSSL_cleanse(stable.data(), stable.size());

  record.plain.push_back({"cluster", mothershipSecretText(cluster.name)});
  if (cluster.bootstrapSshUser.size()) record.plain.push_back({"SSH user", mothershipSecretText(cluster.bootstrapSshUser)});
  for (const ClusterMachine& machine : cluster.topology.machines)
    if (machine.ssh.address.size()) record.plain.push_back({"machine", mothershipSecretText(machine.ssh.address)});
  if (cluster.bootstrapSshKeyPackage.publicKeyOpenSSH.size())
    record.plain.push_back({"SSH public key", mothershipSecretText(cluster.bootstrapSshKeyPackage.publicKeyOpenSSH)});
  if (cluster.bootstrapSshKeyPackage.privateKeyOpenSSH.size())
    record.concealed.push_back({"SSH private key", mothershipSecretText(cluster.bootstrapSshKeyPackage.privateKeyOpenSSH)});
  return ok;
}

static inline std::string mothershipFleetSecretKey(uint128_t fleetUUID)
{
  String text;
  text.assignItoh(fleetUUID);
  return "fleet/" + mothershipSecretText(text);
}

// The signing key, the roster and the application IDs. What each cluster has
// been told changes often and is learned again by asking.
static inline bool mothershipFleetSecretRecord(const MothershipFleetRecord& fleet, MothershipSecretRecord& record)
{
  record = {};
  record.key = mothershipFleetSecretKey(fleet.roster.fleetUUID);
  record.title = "Prodigy fleet";
  String bytes, stable;
  MothershipFleetRecord identity = fleet;
  for (MothershipFleetMember& member : identity.members)
  {
    const uint128_t clusterUUID = member.clusterUUID;
    OPENSSL_cleanse(member.pendingPrivateKey.data(), member.pendingPrivateKey.size());
    member = {};
    member.clusterUUID = clusterUUID;
  }
  identity.leavers.clear();
  const bool ok = mothershipEncodeFleetRecord(fleet, bytes) && mothershipEncodeFleetRecord(identity, stable) && mothershipSecretDigest(stable, record.digest);
  record.bytes = mothershipSecretText(bytes);
  OPENSSL_cleanse(bytes.data(), bytes.size());
  OPENSSL_cleanse(stable.data(), stable.size());
  record.plain.push_back({"clusters", std::to_string(fleet.roster.clusters.size())});
  return ok;
}

static inline bool mothershipCredentialSecretRecord(const MothershipProviderCredential& credential, MothershipSecretRecord& record)
{
  record = {};
  record.key = "credential/" + mothershipSecretText(credential.name);
  record.title = "Prodigy provider credential " + mothershipSecretText(credential.name);
  MothershipProviderCredential copy = credential;
  String bytes;
  BitseryEngine::serialize(bytes, copy);
  record.bytes = mothershipSecretText(bytes);
  const bool ok = credential.name.size() > 0 && mothershipSecretDigest(bytes, record.digest);
  OPENSSL_cleanse(bytes.data(), bytes.size());
  if (credential.material.size()) record.concealed.push_back({"material", mothershipSecretText(credential.material)});
  return ok;
}
