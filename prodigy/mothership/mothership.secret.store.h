#pragma once

// Keeps a copy of every record that a fresh machine cannot regain in a
// 1Password vault, so losing the machine loses no cluster and another one can
// take over. mothership.secret.records.h says which records those are. The
// local registry stays the working copy. This file moves records to and from
// 1Password through its official CLI, `op`, and never lets one Mothership
// silently overwrite what another stored:
//
//   - each item carries a digest, and the last item version seen is remembered;
//   - an item changed elsewhere since then is a named conflict, never replaced
//     without being asked;
//   - an item is deleted only after its record was removed or its operation
//     ended;
//   - an unfinished operation names the machine that runs it. Another machine
//     that restored it runs it only when it is told to;
//   - a record that is too large for one item continues in others, which its
//     own item names. They are stored first and deleted last.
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
#include <charconv>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

// Every kind of item, in the order in which a restore needs them: a cluster
// names its credentials, and the last four belong to a cluster. A newer
// Mothership can store a kind or a version that this one does not know. This
// one leaves such an item alone and names it.
struct MothershipSecretKind {
  std::string_view name;
  uint64_t version;
  bool ofCluster; // its key is <kind>/<cluster UUID>, and it can end before the cluster does
  bool operation; // work that was started and has not ended
};

constexpr inline MothershipSecretKind mothershipSecretKinds[] = {
    {"credential", 1, false, false},
    {"acme-account", 1, false, false},
    {"fleet", 1, false, false},
    {"cluster", 1, false, false},
    {"origin", 1, true, false},
    {"cleanup", 1, true, true},
    {"recovery", 1, true, true},
    {"reseed", 1, true, true},
};

static inline const MothershipSecretKind *mothershipSecretKind(std::string_view key)
{
  const std::string_view name = key.substr(0, key.find('/'));
  for (const MothershipSecretKind& kind : mothershipSecretKinds)
    if (kind.name == name && key.size() > name.size() + 1) return &kind;
  return nullptr;
}

// The key of the cluster that an item of this key belongs to, or empty.
static inline std::string mothershipSecretOwnerKey(std::string_view key)
{
  const MothershipSecretKind *kind = mothershipSecretKind(key);
  return kind && kind->ofCluster ? "cluster" + std::string(key.substr(key.find('/'))) : std::string();
}

struct MothershipSecretRecord {
  std::string key; // <kind>/<cluster UUID or name>
  std::string title;
  std::string digest;
  std::string bytes; // the registry record
  std::string problem; // why the registry cannot give this record, or empty
  bool operation = false; // it holds unfinished work, which one machine runs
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

static inline std::string mothershipSecretText(const String& value)
{
  return std::string(reinterpret_cast<const char *>(value.data()), value.size());
}

static inline bool mothershipSecretDigest(const String& bytes, std::string& digest)
{
  String hex, failure;
  if (!prodigyComputeSHA256Hex(bytes, hex, &failure)) return false;
  digest = mothershipSecretText(hex);
  return true;
}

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

// 1Password documents no size limit for an item. Its forum names 4 MB for the
// encrypted item, which holds a record encoded twice. This stays well below.
constexpr inline size_t mothershipSecretPartBytes = 1u << 20;
constexpr inline size_t mothershipSecretMaximumParts = 64;

class MothershipSecretStore {
public:

  using Runner = std::function<bool(const std::vector<std::string>&, const std::string&, std::string&, std::string&)>;

  struct Entry {
    std::string id, digest;
    uint64_t version = 0;
    bool deleting = false; // removed here, not yet deleted in 1Password
    std::string startedOn, startedAt; // of an operation: the machine that runs it, and since when
    bool restored = false; // this machine restored the operation and was not told to run it
  };

  struct Outcome {
    std::string key, action, failure; // action: created, updated, adopted, unchanged, deleted, restored
    bool conflict = false; // another Mothership changed the item, or deleted it
    bool gone = false; // and it was deleted
  };

  std::string vault, account;
  std::map<std::string, Entry> entries;
  int64_t retryAfterMs = 0; // automatic copies wait this long after a failure

private:

  std::string path;
  Runner run;
  int lock = -1;
  std::chrono::seconds lockLimit {0}; // zero waits as long as it takes

  struct Remote {
    std::string id;
    uint64_t version = 0;
  };

  struct Item {
    std::string id, key, digest, bytes, startedOn, startedAt;
    std::string content; // the digest of the bytes, if other items hold the rest
    std::vector<std::string> rest; // the IDs of those items, in order
    uint64_t version = 0, recordVersion = 1;

    ~Item() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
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

  static bool parseItem(const std::string& json, Item& item)
  {
    simdjson::dom::parser parser;
    simdjson::dom::element root;
    std::string_view text;
    if (parser.parse(json).get(root) || root["id"].get(text)) return false;
    item.id = text;
    if (root["version"].get(item.version)) return false;
    simdjson::dom::array fields;
    if (root["fields"].get(fields)) return true;
    for (simdjson::dom::element field : fields)
    {
      std::string_view label, value;
      if (field["label"].get(label) || field["value"].get(value)) continue;
      if (label == "digest") item.digest = value;
      else if (label == "record key") item.key = value;
      else if (label == "started on") item.startedOn = value;
      else if (label == "started at") item.startedAt = value;
      else if (label == "record digest") item.content = value;
      else if (label == "record continues in") item.rest.emplace_back(value);
      else if (label == "record version")
      {
        // Items stored before there were versions have no such field.
        const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), item.recordVersion);
        if (error != std::errc() || end != value.data() + value.size()) item.recordVersion = 0;
      }
      else if (label == "record")
      {
        String decoded;
        if (!Base64::decode(reinterpret_cast<const uint8_t *>(value.data()), value.size(), decoded)) return false;
        item.bytes.assign(reinterpret_cast<const char *>(decoded.data()), decoded.size());
        OPENSSL_cleanse(decoded.data(), decoded.size());
      }
    }
    return true;
  }

  // The items that continue a record, by its key, and then by the digest of the
  // whole record and the number of the part, as the last list() found them.
  mutable std::map<std::string, std::map<std::string, std::string>> parts;

  // Every item this vault holds for Prodigy, by record key.
  bool list(std::map<std::string, Remote>& remotes, std::string& failure) const
  {
    remotes.clear();
    parts.clear();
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
    constexpr std::string_view prefix = "prodigy/", partPrefix = "prodigy-part/";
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
        if (tag.get(name)) continue;
        if (name.starts_with(partPrefix))
        {
          // <digest>/<number>/<key>
          name.remove_prefix(partPrefix.size());
          const size_t digest = name.find('/'), number = digest == std::string_view::npos ? digest : name.find('/', digest + 1);
          if (number != std::string_view::npos) parts[std::string(name.substr(number + 1))][std::string(name.substr(0, number))] = id;
          continue;
        }
        if (!name.starts_with(prefix)) continue;
        if (!remotes.emplace(std::string(name.substr(prefix.size())), remote).second)
        {
          failure = "1Password holds two items for " + std::string(name.substr(prefix.size())) + "; delete the wrong one";
          return false;
        }
      }
    }
    return true;
  }

  bool fetchOne(const std::string& id, Item& item, std::string& failure) const
  {
    std::string output;
    if (!call({"item", "get", id, "--vault", vault, "--reveal", "--format", "json"}, {}, output, failure)) return false;
    const bool ok = parseItem(output, item) && item.id == id;
    OPENSSL_cleanse(output.data(), output.size());
    if (!ok) failure = "1Password answered with an unreadable item";
    return ok;
  }

  // An item with its whole record.
  bool fetch(const std::string& id, Item& item, std::string& failure) const
  {
    if (!fetchOne(id, item, failure)) return false;
    if (item.rest.empty()) return true;
    String whole;
    whole.append(reinterpret_cast<const uint8_t *>(item.bytes.data()), item.bytes.size());
    bool ok = item.rest.size() < mothershipSecretMaximumParts;
    for (size_t index = 0; ok && index < item.rest.size(); ++index)
    {
      Item part;
      ok = fetchOne(item.rest[index], part, failure);
      if (ok) whole.append(reinterpret_cast<const uint8_t *>(part.bytes.data()), part.bytes.size());
      else failure = "part " + std::to_string(index + 2) + " of its record cannot be read: " + failure;
    }
    std::string content;
    if (ok && (!mothershipSecretDigest(whole, content) || content != item.content)) ok = false;
    if (ok)
    {
      OPENSSL_cleanse(item.bytes.data(), item.bytes.size());
      item.bytes = mothershipSecretText(whole);
    }
    else if (failure.empty()) failure = "the parts of its record do not belong together; syncSecretStore --replace stores it again where the record is";
    OPENSSL_cleanse(whole.data(), whole.size());
    return ok;
  }

  static std::string thisMachine(void)
  {
    char name[256] = {};
    if (::gethostname(name, sizeof(name) - 1) != 0 || name[0] == '\0') return "an unnamed machine";
    return name;
  }

  static std::string timeNow(void)
  {
    const time_t now = ::time(nullptr);
    struct tm utc = {};
    char text[32] = {};
    if (::gmtime_r(&now, &utc) == nullptr || ::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc) == 0) return "an unknown time";
    return text;
  }

  // An item under construction.
  struct Draft {
    std::string json;
    uint32_t fields = 0;

    Draft(const std::string& title, const std::string& tag, const char *notes)
    {
      json = "{\"title\":";
      appendJSON(json, title);
      json += ",\"category\":\"SECURE_NOTE\",\"tags\":[\"prodigy\",";
      appendJSON(json, tag);
      json += "],\"fields\":[{\"id\":\"notesPlain\",\"type\":\"STRING\",\"purpose\":\"NOTES\",\"label\":\"notesPlain\",\"value\":";
      appendJSON(json, notes);
      json += '}';
    }
    ~Draft() { OPENSSL_cleanse(json.data(), json.size()); }

    void field(const char *type, const std::string& label, std::string_view value)
    {
      json += ",{\"id\":\"prodigy" + std::to_string(fields++) + "\",\"type\":\"" + type + "\",\"label\":";
      appendJSON(json, label);
      json += ",\"value\":";
      appendJSON(json, value);
      json += '}';
    }

    void record(std::string_view bytes)
    {
      String encoded;
      Base64::encodePadded(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size(), encoded);
      field("CONCEALED", "record", std::string_view(reinterpret_cast<const char *>(encoded.data()), encoded.size()));
      OPENSSL_cleanse(encoded.data(), encoded.size());
      json += "]}";
    }
  };

  // Creates an item, or replaces the one with an ID, and answers its ID.
  bool write(const Draft& draft, const std::string& existingID, std::string& id, std::string& failure) const
  {
    std::string output;
    Item answer;
    const bool ok = existingID.empty() ? call({"item", "create", "-", "--vault", vault, "--format", "json"}, draft.json, output, failure)
                                       : call({"item", "edit", existingID, "--vault", vault, "--format", "json"}, draft.json, output, failure);
    const bool parsed = ok && parseItem(output, answer);
    OPENSSL_cleanse(output.data(), output.size());
    id = answer.id;
    if (ok && !parsed) failure = "1Password did not confirm the stored item";
    return parsed;
  }

  // Deletes the items that continue a record, but not those of this content.
  // One that stays is deleted with the next copy, or with the record.
  bool eraseParts(const std::string& key, const std::string& content, std::string& failure) const
  {
    auto& held = parts[key];
    for (auto part = held.begin(); part != held.end();)
    {
      std::string output;
      if (!content.empty() && part->first.starts_with(content + "/")) ++part;
      else if (call({"item", "delete", part->second, "--vault", vault}, {}, output, failure)) part = held.erase(part);
      else return false;
    }
    return true;
  }

  // Follows a list(), which says what is there from an interrupted copy.
  // `rewrite` trusts none of that.
  bool store(const MothershipSecretRecord& record, const std::string& existingID, std::string& failure, bool rewrite = false)
  {
    Entry entry;
    if (record.operation)
    {
      const auto known = entries.find(record.key);
      const bool started = known != entries.end() && !known->second.startedOn.empty();
      entry.startedOn = started ? known->second.startedOn : thisMachine();
      entry.startedAt = started ? known->second.startedAt : timeNow();
      entry.restored = started && known->second.restored;
    }
    const std::string_view bytes = record.bytes;
    const size_t count = (bytes.size() + mothershipSecretPartBytes - 1) / mothershipSecretPartBytes;
    if (count > mothershipSecretMaximumParts)
    {
      failure = "it has " + std::to_string(bytes.size() >> 20) + " MiB, and a copy in 1Password can have " +
                std::to_string(mothershipSecretMaximumParts * mothershipSecretPartBytes >> 20) + " MiB";
      return false;
    }
    std::string content;
    std::vector<std::string> rest;
    if (count > 1)
    {
      String whole;
      whole.append(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
      const bool ok = mothershipSecretDigest(whole, content);
      OPENSSL_cleanse(whole.data(), whole.size());
      if (!ok)
      {
        failure = "its digest cannot be computed";
        return false;
      }
    }
    for (size_t index = 1; index < count; ++index)
    {
      const std::string name = content + "/" + std::to_string(index + 1);
      std::string& id = parts[record.key][name];
      if (id.empty() || rewrite)
      {
        Draft part(record.title + ", part " + std::to_string(index + 1) + " of " + std::to_string(count), "prodigy-part/" + name + "/" + record.key,
                   "Continues another item of Prodigy Mothership, which deletes it with that one. Do not edit.");
        part.record(bytes.substr(index * mothershipSecretPartBytes, mothershipSecretPartBytes));
        if (!write(part, std::string(id), id, failure))
        {
          parts[record.key].erase(name);
          return false;
        }
      }
      rest.push_back(id);
    }

    Draft draft(record.title, "prodigy/" + record.key,
                "Kept by Prodigy Mothership. Mothership restores from it and deletes it with the cluster or credential. Do not edit.");
    for (const auto& [label, value] : record.plain) draft.field("STRING", label, value);
    for (const auto& [label, value] : record.concealed) draft.field("CONCEALED", label, value);
    if (!entry.startedOn.empty()) draft.field("STRING", "started on", entry.startedOn);
    if (!entry.startedAt.empty()) draft.field("STRING", "started at", entry.startedAt);
    draft.field("STRING", "record key", record.key);
    draft.field("STRING", "record version", std::to_string(mothershipSecretKind(record.key)->version));
    draft.field("STRING", "digest", record.digest);
    if (!content.empty()) draft.field("STRING", "record digest", content);
    for (const std::string& id : rest) draft.field("STRING", "record continues in", id);
    draft.record(bytes.substr(0, mothershipSecretPartBytes));
    Item kept;
    std::string id;
    if (!write(draft, existingID, id, failure)) return false;
    // Trust the vault's copy, not the write's answer.
    if (!fetch(id, kept, failure)) return false;
    if (kept.digest != record.digest || kept.bytes != record.bytes)
    {
      failure = "1Password returned a different item than Mothership stored";
      return false;
    }
    entry.id = kept.id;
    entry.digest = record.digest;
    entry.version = kept.version;
    entries[record.key] = std::move(entry);
    std::string ignored;
    (void)eraseParts(record.key, content, ignored);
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
        // Only operations have these.
        if (!item.value["startedOn"].get(id)) entry.startedOn = id;
        if (!item.value["startedAt"].get(id)) entry.startedAt = id;
        if (item.value["restored"].get(entry.restored)) entry.restored = false;
        entries.emplace(std::string(item.key), std::move(entry));
      }
    if (!ok) failure = "cannot read " + path;
    return ok;
  }

public:

  explicit MothershipSecretStore(std::string statePath = defaultPath(), Runner runner = [](const auto& arguments, const auto& input, auto& output, auto& failure) {
    return mothershipRunSecretTool(arguments, input, output, failure);
  }) : path(std::move(statePath)), run(std::move(runner)) {}

  // For work that cannot wait for a person to unlock 1Password: everything the
  // store does, its lock included, ends within these seconds.
  explicit MothershipSecretStore(std::chrono::seconds limit)
      : path(defaultPath()), run([end = std::chrono::steady_clock::now() + limit](const auto& arguments, const auto& input, auto& output, auto& failure) {
          const auto left = std::chrono::ceil<std::chrono::seconds>(end - std::chrono::steady_clock::now()).count();
          if (left > 0) return mothershipRunSecretTool(arguments, input, output, failure, int(left));
          failure = "1Password did not answer in time";
          return false;
        }), lockLimit(limit) {}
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
    bool locked = false;
    if (lock >= 0 && lockLimit.count() > 0)
    {
      const auto end = std::chrono::steady_clock::now() + lockLimit;
      while (!(locked = ::flock(lock, LOCK_EX | LOCK_NB) == 0) && errno == EWOULDBLOCK && std::chrono::steady_clock::now() < end) ::usleep(100'000);
    }
    else locked = lock >= 0 && ::flock(lock, LOCK_EX) == 0;
    if (!locked)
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
      json += ",\"version\":" + std::to_string(entry.version) + ",\"deleting\":" + (entry.deleting ? "true" : "false");
      if (!entry.startedOn.empty())
      {
        json += ",\"startedOn\":";
        appendJSON(json, entry.startedOn);
        json += ",\"startedAt\":";
        appendJSON(json, entry.startedAt);
      }
      if (entry.restored) json += ",\"restored\":true";
      json += '}';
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

  // Chooses the vault. If the account has none by that name, it is created, or
  // refused if only an existing one will do.
  bool configure(const std::string& vaultName, const std::string& accountName, bool& createdVault, std::string& failure, bool mustExist = false)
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
    if (found.empty() && mustExist)
    {
      failure = "1Password has no vault named " + vaultName;
      return false;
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
    if (vault != found)
    {
      // Another vault holds none of these items. Which operations are run by
      // another machine stays true.
      std::erase_if(entries, [](const auto& entry) { return !entry.second.restored; });
      for (auto& [key, entry] : entries)
      {
        entry.id.clear();
        entry.digest.clear();
        entry.version = 0;
        entry.deleting = false;
      }
    }
    vault = found;
    retryAfterMs = 0;
    return save(failure);
  }

  bool stale(const MothershipSecretRecord& record) const
  {
    const auto known = entries.find(record.key);
    return known == entries.end() || known->second.deleting || known->second.digest != record.digest;
  }

  // The records whose current copy 1Password lacks, as far as is known here.
  std::vector<const MothershipSecretRecord *> uncopied(const std::vector<MothershipSecretRecord>& records) const
  {
    std::vector<const MothershipSecretRecord *> all;
    for (const auto& record : records)
      if (!record.problem.empty() || stale(record)) all.push_back(&record);
    return all;
  }

  // Copies changed records to 1Password and finishes outstanding deletions.
  // Answers false if any record could not be copied; outcomes name each. The
  // record of `verifyKey` is compared with 1Password even if it did not change.
  bool push(const std::vector<MothershipSecretRecord>& records, const std::string& replaceKey, std::vector<Outcome>& outcomes, std::string& failure,
            const std::string& verifyKey = {})
  {
    const auto find = [&](const std::string& key) {
      return std::find_if(records.begin(), records.end(), [&](const auto& record) { return record.key == key; });
    };
    bool needed = !replaceKey.empty() || !verifyKey.empty();
    for (const auto& record : records) needed = needed || !record.problem.empty() || stale(record);
    for (auto& [key, entry] : entries)
    {
      // An operation ended, or an origin was revoked, if its record is gone
      // while its cluster is still there. A registry that lost everything
      // proves nothing. Nor does a restore that stopped before its record.
      const std::string owner = mothershipSecretOwnerKey(key);
      if (!owner.empty() && !entry.restored && find(key) == records.end() && find(owner) != records.end()) entry.deleting = true;
      needed = needed || entry.deleting;
    }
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
      const auto record = find(key);
      const bool stays = record != records.end() &&
                         (!record->problem.empty() || (remote != remotes.end() && remote->second.id == entry.id && record->digest == entry.digest));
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
      if (record.problem.empty() && !replace && record.key != verifyKey && !stale(record)) continue;
      Outcome outcome = {record.key, "updated", record.problem};
      const auto remote = remotes.find(record.key);
      const auto known = entries.find(record.key);
      if (!record.problem.empty()) {}
      else if (remote == remotes.end())
      {
        outcome.action = "created";
        if (known != entries.end() && !known->second.id.empty() && !replace)
        {
          outcome.failure = mothershipSecretOwnerKey(record.key).empty() || !record.operation
              ? "its 1Password item was deleted elsewhere; use syncSecretStore --replace to store it again"
              : "its 1Password item was deleted elsewhere, as happens when another machine finishes the operation; use restoreSecretStore --replace to drop it here or syncSecretStore --replace to store it again";
          outcome.conflict = outcome.gone = true;
        }
        else (void)store(record, {}, outcome.failure);
      }
      else if (!replace && (known == entries.end() || known->second.id != remote->second.id || known->second.version != remote->second.version))
      {
        Item item;
        if (fetch(remote->second.id, item, outcome.failure))
        {
          const bool ours = known != entries.end() && known->second.id == remote->second.id;
          if (known != entries.end() && record.operation && !sameStart(known->second, item))
          {
            outcome.failure = "the operation is now run by " + item.startedOn + ", since " + item.startedAt +
                              "; use restoreSecretStore --replace to take its state or syncSecretStore --replace to keep this one";
            outcome.conflict = true;
          }
          else if (item.digest == record.digest && item.bytes.size() > 0)
          {
            outcome.action = "adopted";
            const bool restored = known != entries.end() && known->second.restored;
            entries[record.key] = {remote->second.id, item.digest, item.version, false, item.startedOn, item.startedAt, restored};
            (void)save(outcome.failure);
          }
          else if (ours && item.digest == known->second.digest)
            (void)store(record, remote->second.id, outcome.failure); // only its title or notes changed
          else
          {
            outcome.failure = "1Password holds a different copy, stored by another Mothership; use restoreSecretStore to take it or syncSecretStore --replace to keep this one";
            outcome.conflict = true;
          }
        }
      }
      else if (replace || stale(record)) (void)store(record, remote->second.id, outcome.failure, replace);
      else continue;
      if (!outcome.failure.empty()) complete = false;
      outcomes.push_back(std::move(outcome));
    }
    if (!complete)
      for (const auto& outcome : outcomes)
        if (!outcome.failure.empty()) { failure = outcome.key + ": " + outcome.failure; break; }
    return complete;
  }

  // Takes over a restored operation, because its command was told to. Another
  // machine that runs it is told so by the item. `ended` answers that the
  // operation ended elsewhere. `reached` answers whether 1Password could be
  // asked; if not, the operation is taken over all the same.
  bool takeOver(const MothershipSecretRecord& record, bool& ended, bool& reached, std::string& failure)
  {
    ended = false;
    std::map<std::string, Remote> remotes;
    Entry& entry = entries[record.key];
    reached = list(remotes, failure);
    if (reached)
    {
      const auto remote = remotes.find(record.key);
      // Another machine finished removing this cluster. Its record is still
      // here, and removing it again is how it goes away.
      if (remote == remotes.end() && mothershipSecretOwnerKey(record.key).empty()) entry.id.clear();
      else if (remote == remotes.end() || remote->second.id != entry.id)
      {
        ended = remote == remotes.end();
        failure = ended ? "it ended on another machine" : "1Password holds another copy; use restoreSecretStore " + record.key + " --replace to take it";
        return false;
      }
      else if (remote->second.version != entry.version)
      {
        Item item;
        if (!(reached = fetch(remote->second.id, item, failure))) {}
        else if (item.digest != entry.digest || !sameStart(entry, item))
        {
          failure = item.startedOn + " changed it since it was restored; make sure that it stopped there, then use restoreSecretStore " + record.key + " --replace";
          return false;
        }
        else entry.version = item.version;
      }
    }
    entry.startedOn = thisMachine();
    entry.startedAt = timeNow();
    entry.restored = false;
    entry.digest.clear(); // so that the next copy tells the others
    std::string storeFailure;
    if (!save(failure)) return false;
    if (reached && !store(record, entry.id, storeFailure))
    {
      reached = false;
      failure = storeFailure;
    }
    return true;
  }

  // Forgets restored operations that ended elsewhere, if nobody changed them
  // here, and the operation `endedKey`, which the caller was told has ended.
  // `drop` takes the record out of the registry.
  bool dropEnded(const std::vector<MothershipSecretRecord>& records, const std::function<bool(const std::string& key, std::string& failure)>& drop,
                 std::vector<Outcome>& outcomes, std::string& failure, const std::string& endedKey = {})
  {
    std::vector<std::string> candidates;
    for (const auto& [key, entry] : entries)
      if (!mothershipSecretOwnerKey(key).empty() && std::any_of(records.begin(), records.end(), [&](const auto& record) {
            return record.key == key && record.operation && (key == endedKey || (entry.restored && record.digest == entry.digest));
          }))
        candidates.push_back(key);
    if (candidates.empty()) return true;
    std::map<std::string, Remote> remotes;
    if (!list(remotes, failure)) return false;
    bool complete = true;
    for (const std::string& key : candidates)
    {
      if (remotes.contains(key)) continue;
      Outcome outcome = {key, "ended elsewhere", {}};
      if (drop(key, outcome.failure))
      {
        entries.erase(key);
        (void)save(outcome.failure);
      }
      if (!outcome.failure.empty())
      {
        complete = false;
        if (failure.empty()) failure = key + ": " + outcome.failure;
      }
      outcomes.push_back(std::move(outcome));
    }
    return complete;
  }

  // Removes a record, which `removeRecord` does, and then its item and those
  // that belong to it, now or at the next sync if 1Password cannot be reached.
  // `kept` answers that the item is another Mothership's copy, which stays.
  bool remove(const std::string& key, const std::function<bool()>& removeRecord, bool& kept, std::string& failure)
  {
    kept = false;
    std::map<std::string, Remote> remotes;
    // Durable first, so that the next command deletes the item if this one
    // stops at any point below. If the record is still there then, that
    // command keeps the item.
    const bool existed = entries.contains(key);
    entries[key].deleting = true;
    std::vector<std::string> dependents;
    for (auto& [other, entry] : entries)
      if (mothershipSecretOwnerKey(other) == key)
      {
        entry.deleting = true;
        dependents.push_back(other);
      }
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
    for (const std::string& other : dependents)
    {
      bool ignored = false;
      if (!erase(other, remotes, ignored, failure)) return false;
    }
    return erase(key, remotes, kept, failure);
  }

  // Hands every selected item to `import` unless this machine's own copy
  // changed. `local` answers this machine's digest for a key, or empty. A
  // selected cluster brings what belongs to it, and `replace` discards local
  // changes of the selected record alone.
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
    const auto selected = [&](const std::string& key) { return onlyKey.empty() || key == onlyKey || mothershipSecretOwnerKey(key) == onlyKey; };
    std::vector<std::string> order;
    for (const MothershipSecretKind& kind : mothershipSecretKinds)
      for (const auto& [key, remote] : remotes)
        if (mothershipSecretKind(key) == &kind && selected(key)) order.push_back(key);
    for (const auto& [key, remote] : remotes)
      if (mothershipSecretKind(key) == nullptr && selected(key)) order.push_back(key);
    for (const std::string& key : order)
    {
      Outcome outcome = {key, "restored", {}};
      const MothershipSecretKind *kind = mothershipSecretKind(key);
      Item item;
      if (kind == nullptr) outcome.failure = "this Mothership does not know this kind of item; use the newer Mothership that stored it";
      else if (fetch(remotes[key].id, item, outcome.failure))
      {
        const std::string current = local(key);
        const auto known = entries.find(key);
        Entry entry = {remotes[key].id, item.digest, item.version, false, item.startedOn, item.startedAt, false};
        if (item.recordVersion != kind->version)
          outcome.failure = "its item has version " + std::to_string(item.recordVersion) + " and this Mothership knows only version " +
                            std::to_string(kind->version) + "; use the newer Mothership that stored it";
        else if (item.key != key || item.digest.empty() || item.bytes.empty()) outcome.failure = "its 1Password item is incomplete";
        else if (current == item.digest)
        {
          outcome.action = "unchanged";
          // A copy that this machine already runs stays its own.
          entry.restored = !item.startedOn.empty() && (known == entries.end() || known->second.restored || !sameStart(known->second, item));
        }
        else if (!current.empty() && !(replace && key == onlyKey) && (known == entries.end() || known->second.digest != current))
          outcome.failure = "this Mothership's copy has changes 1Password lacks; pass --replace to discard them";
        else
        {
          // Before the record itself: a stop in between must not leave an
          // operation that looks like this machine's own.
          entry.restored = !item.startedOn.empty();
          if (entry.restored)
          {
            entries[key] = entry;
            (void)save(outcome.failure);
          }
          if (outcome.failure.empty() && import(key, item.bytes, outcome.failure) && local(key) != item.digest)
            outcome.failure = "the restored record does not match its digest";
        }
        if (outcome.failure.empty())
        {
          entries[key] = entry;
          (void)save(outcome.failure);
        }
      }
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

  static bool sameStart(const Entry& entry, const Item& item)
  {
    return entry.startedOn == item.startedOn && entry.startedAt == item.startedAt;
  }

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
        Item item;
        if (!fetchOne(remote->second.id, item, failure)) return false;
        ours = item.digest == known->second.digest && sameStart(known->second, item);
      }
      std::string output;
      if (ours && !call({"item", "delete", remote->second.id, "--vault", vault}, {}, output, failure)) return false;
      kept = !ours;
    }
    if (!kept && !eraseParts(key, {}, failure)) return false;
    entries.erase(key);
    return save(failure);
  }
};

static inline std::string mothershipClusterSecretKey(uint128_t clusterUUID)
{
  String text;
  text.assignItoh(clusterUUID);
  return "cluster/" + mothershipSecretText(text);
}

// Reports refresh a cluster's record constantly. Only its settings, keys and
// machine addresses decide whether 1Password needs a new copy.
static inline bool mothershipClusterSecretRecord(const MothershipProdigyCluster& cluster, MothershipSecretRecord& record)
{
  record = {};
  record.key = mothershipClusterSecretKey(cluster.clusterUUID);
  record.title = "Prodigy cluster " + mothershipSecretText(cluster.name);
  record.operation = cluster.removalCommitted;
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
  size_t named = 0; // for a person; the record has them all
  for (const ClusterMachine& machine : cluster.topology.machines)
    if (machine.ssh.address.size() && ++named <= 1000) record.plain.push_back({"machine", mothershipSecretText(machine.ssh.address)});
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
