#include <prodigy/dev/tests/test_scratch.h>
#include <networking/includes.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/mothership/mothership.stateful.copies.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/file.h>
#include <thread>
#include <vector>

static int failures = 0;

static void expect(bool condition, const std::string& name)
{
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL: %s\n", name.c_str());
}

static std::string contentsOf(const std::filesystem::path& path)
{
  std::ifstream file(path, std::ios::binary);
  std::ostringstream text;
  text << file.rdbuf();
  return text.str();
}

static void write(const std::filesystem::path& path, const std::string& contents)
{
  std::filesystem::create_directories(path.parent_path());
  std::ofstream(path, std::ios::binary | std::ios::trunc) << contents;
}

static void replace(std::string& text, const std::string& from, const std::string& to)
{
  const size_t at = text.find(from);
  expect(at != text.npos && text.find(from, at + 1) == text.npos, "the script has one: " + from);
  if (at != text.npos) text.replace(at, from.size(), to);
}

// The container store of one machine, with one free copy of two images.
struct Store {
  static constexpr uint128_t uuid = 0x7301;
  static constexpr uint64_t deploymentID = 0x0003000000000005;
  std::filesystem::path root, record, images[2], target;
  // Runs after the first checks, just before the copy is read.
  std::string meanwhile;

  explicit Store(const std::string& scratch)
  {
    std::string path = scratch + "/store-XXXXXX";
    root = std::filesystem::canonical(mkdtemp(path.data()));
    record = root / "containers/.stateful-storage/29441";
    for (int index = 0; index < 2; ++index)
    {
      images[index] = root / ("disk" + std::to_string(index)) / ".prodigy/container-storage/29441.btrfs.loop";
      write(images[index], std::string(size_t(70'000 + index * 9'999), char('a' + index)) + "end");
    }
    write(root / "mounts", "/dev/sda1 / ext4 rw 0 0\n");
    std::filesystem::create_directories(root / "containers/.storage-teardowns");
    std::filesystem::create_directories(root / "containers/storage/29441");
    describe("v1 29441 844424930131973 2 512 1700000000000");
    target = root / "copy.tar";
  }

  ~Store() { std::filesystem::remove_all(root); }

  void describe(const std::string& line, bool withImages = true)
  {
    write(record, line + "\n" + (withImages ? images[0].string() + "\n" + images[1].string() + "\n" : ""));
  }

  std::string script(void) const
  {
    String built;
    mothershipBuildStatefulCopyExtractScript(uuid, deploymentID, 2, built, (root / "containers").c_str());
    std::string text(reinterpret_cast<const char *>(built.data()), built.size());
    replace(text, "/proc/self/mounts", (root / "mounts").string());
    replace(text, "/sys/block/", (root / "block").string() + "/");
    replace(text, "before=$(state)\n", "before=$(state)\n" + meanwhile + "\n");
    write(root / "script", text);
    return "bash '" + (root / "script").string() + "' 2>'" + (root / "errors").string() + "'";
  }

  // What the machine sends, and whether its command succeeded.
  bool send(std::string& stream) const
  {
    FILE *pipe = popen(script().c_str(), "r");
    if (pipe == nullptr) return false;
    char block[8192];
    for (size_t size = 0; (size = fread(block, 1, sizeof(block), pipe)) > 0;) stream.append(block, size);
    return pclose(pipe) == 0;
  }

  bool receive(const std::string& stream, String& failure, size_t chunk = 777) const
  {
    MothershipStatefulCopyFile file;
    if (!file.open(target.string(), failure)) return false;
    for (size_t offset = 0; offset < stream.size(); offset += chunk)
      if (!file.receive(reinterpret_cast<const uint8_t *>(stream.data()) + offset, std::min(chunk, stream.size() - offset), failure)) return false;
    return file.finish(failure) && file.bytes() + mothershipStatefulCopyTrailerBytes == stream.size();
  }

  bool nothingLeft(void) const
  {
    for (const auto& entry : std::filesystem::directory_iterator(root))
      if (entry.path().filename().string().starts_with("copy.tar")) return false;
    return true;
  }
};

static void testExtract(const std::string& scratch)
{
  Store store(scratch);
  // The Neuron's exclusive lock is not to be had while the copy is read.
  store.meanwhile = "flock -n -x '" + store.record.string() + "' touch '" + (store.root / "deleted").string() + "' || true";
  const std::string before = contentsOf(store.record);
  std::string stream;
  String failure;
  expect(store.send(stream), "extract_succeeds: " + contentsOf(store.root / "errors"));
  expect(store.receive(stream, failure), std::string("extract_is_verified: ") + failure.c_str());
  expect(!std::filesystem::exists(store.root / "deleted"), "extract_holds_off_a_deletion");
  struct stat status = {};
  expect(::stat(store.target.c_str(), &status) == 0 && (status.st_mode & 07777) == 0600, "extract_is_for_its_owner_only");
  const std::filesystem::path unpacked = store.root / "unpacked";
  std::filesystem::create_directories(unpacked);
  expect(std::system(("tar -xf '" + store.target.string() + "' -C '" + unpacked.string() + "'").c_str()) == 0, "extract_is_a_tar");
  for (const auto& image : store.images)
    expect(contentsOf(unpacked / image.relative_path()) == contentsOf(image) && !contentsOf(image).empty(), "extract_has_the_exact_images");
  expect(contentsOf(unpacked / store.record.relative_path()) == before && contentsOf(store.record) == before, "extract_has_the_record_and_leaves_it");
  size_t names = 0;
  for (const auto& entry : std::filesystem::directory_iterator(store.root)) names += entry.path().filename().string().starts_with("copy.tar");
  expect(names == 1, "extract_leaves_one_file");
  expect(!store.receive(stream, failure) && contentsOf(store.target).size() + mothershipStatefulCopyTrailerBytes == stream.size(),
         "extract_never_replaces_a_file");
}

// Storage without images is a directory.
static void testExtractOfADirectory(const std::string& scratch)
{
  Store store(scratch);
  store.describe("v1 29441 844424930131973 2 512 1700000000000", false);
  write(store.root / "containers/storage/29441/data", "kept");
  std::string stream;
  String failure;
  expect(store.send(stream) && store.receive(stream, failure), "extract_of_a_directory: " + contentsOf(store.root / "errors"));
}

// Anything short of the whole copy leaves no file at all.
static void testDamagedExtractLeavesNothing(const std::string& scratch)
{
  Store store(scratch);
  std::string stream;
  expect(store.send(stream), "damaged_extract_starts_from_a_good_one");
  for (const size_t length : {size_t(0), size_t(50), stream.size() / 2, stream.size() - mothershipStatefulCopyTrailerBytes, stream.size() - 1})
  {
    String failure;
    expect(!store.receive(stream.substr(0, length), failure) && failure.size() > 0 && store.nothingLeft(), "cut_extract_leaves_nothing " + std::to_string(length));
  }
  for (const size_t at : {size_t(0), stream.size() / 2, stream.size() - 60, stream.size() - 2})
  {
    std::string damaged = stream;
    damaged[at] ^= 1;
    String failure;
    expect(!store.receive(damaged, failure) && store.nothingLeft(), "altered_extract_leaves_nothing " + std::to_string(at));
  }
  {
    // As if the program ended: nothing has the name that was asked for.
    MothershipStatefulCopyFile file;
    String failure;
    expect(file.open(store.target.string(), failure) && file.receive(reinterpret_cast<const uint8_t *>(stream.data()), stream.size(), failure) &&
               !std::filesystem::exists(store.target), "unfinished_extract_has_another_name");
    write(store.target, "someone else's");
    expect(!file.finish(failure), "extract_does_not_replace_a_file_made_meanwhile");
  }
  expect(contentsOf(store.target) == "someone else's", "file_made_meanwhile_is_untouched");
}

// Refused by the machine, before it sends anything or before it vouches for it.
static void testRefusedExtract(const std::string& scratch)
{
  using Change = void (*)(Store&);
  struct Refusal {
    const char *name, *reason;
    Change change;
  };
  const Refusal changes[] = {
      {"another deployment", "the record names another copy", [](Store& store) { store.describe("v1 29441 844424930131974 2 512 1700000000000"); }},
      {"another group", "the record names another copy", [](Store& store) { store.describe("v1 29441 844424930131973 1 512 1700000000000"); }},
      {"in use", "a container uses this copy", [](Store& store) { store.describe("v1 29441 844424930131973 2 512 0"); }},
      {"no record", "the machine has no record of this copy", [](Store& store) { std::filesystem::remove(store.record); }},
      {"being deleted", "the machine is deleting this copy", [](Store& store) { write(store.root / "containers/.storage-teardowns/29441", "v1"); }},
      {"mounted", "this copy is mounted", [](Store& store) { write(store.root / "mounts", "/dev/loop3 " + (store.root / "containers/storage/29441").string() + " btrfs rw 0 0\n"); }},
      {"image attached", "a container uses this copy", [](Store& store) { write(store.root / "block/loop3/loop/backing_file", store.images[1].string() + "\n"); }},
      {"image gone", "an image of this copy is not there", [](Store& store) { std::filesystem::remove(store.images[1]); }},
      {"image is a link", "an image of this copy is not there", [](Store& store) { std::filesystem::rename(store.images[1], store.root / "x"); std::filesystem::create_symlink(store.root / "x", store.images[1]); }},
      {"taken over while it is read", "a container took this copy over", [](Store& store) {
         store.meanwhile = "cp '" + store.record.string() + "' '" + store.record.string() + ".new'; mv '" + store.record.string() + ".new' '" + store.record.string() + "'";
       }},
      {"changed while it is read", "this copy changed while it was read", [](Store& store) { store.meanwhile = "printf x >> '" + store.images[0].string() + "'"; }},
      {"deleted while it is read", "", [](Store& store) { store.meanwhile = "rm '" + store.images[0].string() + "'"; }},
      {"deletion starts while it is read", "the machine is deleting this copy", [](Store& store) { store.meanwhile = "touch '" + (store.root / "containers/.storage-teardowns/29441").string() + "'"; }},
  };
  for (const auto& [name, reason, change] : changes)
  {
    Store store(scratch);
    change(store);
    std::string stream;
    String failure;
    const bool sent = store.send(stream);
    const std::string errors = contentsOf(store.root / "errors");
    expect(!sent && !errors.empty() && errors.find(reason) != errors.npos, std::string("extract_is_refused: ") + name + ": " + errors);
    expect(!store.receive(stream, failure) && store.nothingLeft(), std::string("refused_extract_leaves_nothing: ") + name);
  }
}

// The Neuron locks the record first, then says that it deletes the copy. An
// extract that waits for the lock must look only after it has it.
static void testExtractThatWaitsForADeletion(const std::string& scratch)
{
  Store store(scratch);
  const int lock = ::open(store.record.c_str(), O_RDONLY | O_CLOEXEC);
  expect(lock >= 0 && ::flock(lock, LOCK_EX | LOCK_NB) == 0, "deletion_locks_the_record");
  std::string stream;
  bool sent = true;
  std::thread extract([&] { sent = store.send(stream); });
  ::usleep(1'500'000);
  write(store.root / "containers/.storage-teardowns/29441", "v1");
  ::close(lock);
  extract.join();
  const std::string errors = contentsOf(store.root / "errors");
  expect(!sent && stream.empty() && errors.find("the machine is deleting this copy") != errors.npos, "extract_that_waited_for_a_deletion_is_refused: " + errors);
}

static void testCommandLine(void)
{
  MothershipStatefulCopyArguments parsed;
  const char *plain[] = {"cluster", "0x51", "0x61"}, *last[] = {"cluster", "0x51", "0x61", "acceptLastCopy"}, *file[] = {"cluster", "0x51", "0x61", "copy.tar"};
  const char *decimal[] = {"cluster", "81", "0x61", "copy.tar"}, *empty[] = {"cluster", "0x51", "0x61", ""}, *extra[] = {"cluster", "0x51", "0x61", "acceptLastCopy", "x"};
  expect(mothershipParseStatefulCopyArguments(3, plain, false, parsed) && parsed.machineUUID == 0x51 && parsed.containerUUID == 0x61 && !parsed.acceptLastCopy,
         "delete_command_names_one_copy");
  expect(mothershipParseStatefulCopyArguments(4, last, false, parsed) && parsed.acceptLastCopy, "delete_command_takes_the_explicit_word");
  expect(!mothershipParseStatefulCopyArguments(4, file, false, parsed) && !parsed.acceptLastCopy, "delete_command_refuses_another_word");
  expect(mothershipParseStatefulCopyArguments(4, file, true, parsed) && parsed.file == "copy.tar", "extract_command_names_a_file");
  for (const auto& [argc, argv, extract] : {std::tuple {2, plain, false}, std::tuple {3, plain, true}, std::tuple {4, empty, true}, std::tuple {4, decimal, true},
                                           std::tuple {5, extra, false}, std::tuple {5, extra, true}})
    expect(!mothershipParseStatefulCopyArguments(argc, argv, extract, parsed), "command_refuses_incomplete_arguments " + std::to_string(argc));
}

static void testRequestOnTheWire(void)
{
  static_assert(uint16_t(MothershipTopic::statefulCopies) == 98);
  const auto accepts = [](StatefulCopies payload) {
    String frame;
    Message::constructSerialized(frame, payload, MothershipTopic::statefulCopies);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
  };
  StatefulCopies request = {};
  expect(accepts(request), "every_copy_can_be_listed");
  request.action = StatefulCopies::remove;
  request.machineUUID = 0x51;
  request.containerUUID = 0x61;
  expect(!accepts(request), "removal_names_its_cluster");
  request.clusterUUID = 0x41;
  expect(accepts(request), "removal_names_one_copy");
  for (uint128_t StatefulCopies::*part : {&StatefulCopies::machineUUID, &StatefulCopies::containerUUID})
  {
    StatefulCopies incomplete = request;
    incomplete.*part = 0;
    expect(!accepts(incomplete), "removal_needs_machine_and_container");
  }
  StatefulCopies response = request;
  response.success = true;
  expect(!accepts(response) && prodigyStatefulCopiesResponseValid(request, response), "reply_is_no_request");
  response.containerUUID = 0x62;
  expect(!prodigyStatefulCopiesResponseValid(request, response), "reply_names_the_same_copy");
}

static bool has(const String& text, const std::string& part)
{
  return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(part) != std::string_view::npos;
}

static void testReport(void)
{
  ClusterStatusReport report = {};
  for (const uint128_t uuid : {uint128_t(0x51), uint128_t(0x52)}) report.machineReports.emplace_back().machineUUID.assignItoh(uuid);
  expect(!mothershipMasterKnowsStatefulCopies(report), "no_master_is_not_asked");
  report.machineReports[0].runningProdigyVersion.assignItoa(ProdigyStatefulCopiesMinimumVersion);
  report.machineReports[1].currentMaster = true;
  report.machineReports[1].runningProdigyVersion.assignItoa(ProdigyStatefulCopiesMinimumVersion - 1);
  expect(!mothershipMasterKnowsStatefulCopies(report), "older_master_is_not_asked");
  report.machineReports[1].runningProdigyVersion.assignItoa(ProdigyStatefulCopiesMinimumVersion);
  expect(mothershipMasterKnowsStatefulCopies(report), "current_master_is_asked");

  StatefulCopies listed = {};
  StatefulCopyReport copy = {};
  copy.machineUUID = 0x52;
  copy.containerUUID = 0x61;
  copy.deploymentID = (uint64_t(7) << 48) | 5;
  copy.shardGroup = 2;
  copy.storageMB = 512;
  copy.sinceMs = 1'700'000'000'000;
  copy.onMachine = true;
  copy.applicationName.assign("Ledger"_ctv);
  copy.reason.assign("its shard group has 2 of 3 members"_ctv);
  listed.copies.push_back(copy);
  copy.machineUUID = 0x59;
  copy.containerUUID = 0x62;
  copy.deploymentID = 0;
  copy.onMachine = false;
  copy.reason.assign("its machine is away"_ctv);
  listed.copies.push_back(copy);
  listed.omitted = 4;
  const String elsewhere = mothershipAttachStatefulCopies(report, listed);
  String text;
  report.stringify(text);
  expect(report.machineReports[0].statefulCopies.empty() && report.machineReports[1].statefulCopies.size() == 1 &&
             has(text, "statefulCopy container=0x61 application=Ledger deploymentID=" + std::to_string((uint64_t(7) << 48) | 5) +
                           " shardGroup=2 storageMB=512 since=2023-11-14T22:13:20Z state=kept reason=\"its shard group has 2 of 3 members\""),
         "report_lists_a_copy_under_its_machine");
  expect(has(elsewhere, "machine=0x59 statefulCopy container=0x62 application=unknown") && has(elsewhere, "reason=\"its machine is away\"") &&
             has(elsewhere, "omitted=4") && !has(text, "0x62"),
         "report_lists_a_copy_of_a_machine_that_is_away");
}

// The script reaches bash unchanged, whatever shell the SSH user has.
static void testRemoteCommand(const std::string& scratch)
{
  String script, command;
  mothershipBuildStatefulCopyExtractScript(Store::uuid, Store::deploymentID, 2, script);
  mothershipBuildStatefulCopyExtractCommand(Store::uuid, Store::deploymentID, 2, command);
  std::string text(reinterpret_cast<const char *>(command.data()), command.size());
  replace(text, "exec bash -c ", "printf %s ");
  replace(text, "$(id -u)", "0");
  write(scratch + "/command", text);
  expect(std::system(("sh '" + scratch + "/command' >'" + scratch + "/output'").c_str()) == 0 &&
             contentsOf(scratch + "/output") == std::string(reinterpret_cast<const char *>(script.data()), script.size()),
         "remote_command_quotes_the_script");
  replace(text, "\"0\" = 0", "\"7\" = 0");
  write(scratch + "/command", text);
  expect(std::system(("sh '" + scratch + "/command' >/dev/null 2>&1").c_str()) != 0, "remote_command_needs_root");
  std::filesystem::remove(scratch + "/command");
  std::filesystem::remove(scratch + "/output");
}

int main(void)
{
  const std::string scratch = (std::filesystem::temp_directory_path() / "prodigy-stateful-copies").string();
  std::filesystem::create_directories(scratch);
  testExtract(scratch);
  testExtractOfADirectory(scratch);
  testDamagedExtractLeavesNothing(scratch);
  testRefusedExtract(scratch);
  testExtractThatWaitsForADeletion(scratch);
  testCommandLine();
  testRequestOnTheWire();
  testReport();
  testRemoteCommand(scratch);
  std::fprintf(stderr, "prodigy_mothership_stateful_copies_unit failed=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
