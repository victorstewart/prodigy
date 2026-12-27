#pragma once

// How much of its rated write life a drive has used. The Neuron reads it from
// the drive (prodigy/disk.wear.reader.h), a few times a day. It travels in
// MachineDiskHardwareProfile::captures, which every Prodigy version can
// decode, so it needs no topic and no version gate. A master from before this
// takes each published reading for a change of the machine and makes one
// topology version with the same content, until it is updated too.

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <prodigy/machine.hardware.types.h>

class MachineDiskWear {
public:

  // From here on the machine should be replaced: the maker rates the drive
  // for 100 percent.
  static constexpr uint32_t wornPercent = 80;
  // From here on Prodigy replaces a machine that it rented itself
  // (prodigy/brain/machine.replace.h).
  static constexpr uint32_t replacePercent = 90;
  static constexpr uint32_t soonDays = 30;
  // The reason when a drive gave no answer, which it may give next time.
  static constexpr std::string_view silent = "the drive did not answer";

  // False for a drive without a write limit of its own (rotating or virtual).
  // Then reason says which.
  bool applies = true;
  // Why there is no figure. Empty once measured.
  String reason;
  // 100 means the rated writes are used up. Drives report up to 255.
  uint32_t usedPercent = 0;
  // Written in the drive's whole life, also for former tenants. 0: not told.
  uint64_t writtenBytes = 0;
  // What this machine writes per day now, and the days until usedPercent is
  // 100 at the present rate. 0: not known.
  uint64_t dailyBytes = 0;
  uint32_t daysLeft = 0;
  // daysLeft went down to soonDays, and not clearly up again since.
  bool soon = false;
  // The drive's own warnings.
  bool spareLow = false;
  bool unreliable = false;
  bool readOnly = false;
  int64_t readAtMs = 0;

  bool measured(void) const
  {
    return applies && reason.size() == 0;
  }

  bool worn(void) const
  {
    return measured() && (spareLow || usedPercent >= wornPercent || soon);
  }

  // The drive itself says that it no longer works as it should.
  bool failing(void) const
  {
    return measured() && (unreliable || readOnly);
  }

  // One refused command does not hide what the drive said before.
  bool outlasts(const MachineDiskWear& newer) const
  {
    constexpr int64_t patienceMs = 2LL * 24 * 60 * 60 * 1000;
    const int64_t ageMs = newer.readAtMs - readAtMs;
    return measured() && newer.reason.equal(String(silent)) && ageMs >= 0 && ageMs < patienceMs;
  }

  // Everything but the counters, which move with every write.
  bool sameFinding(const MachineDiskWear& other) const
  {
    return applies == other.applies && reason.equals(other.reason) && usedPercent == other.usedPercent && spareLow == other.spareLow &&
           unreliable == other.unreliable && readOnly == other.readOnly && worn() == other.worn();
  }
};

static inline bool prodigyIsDiskWearCapture(const MachineToolCapture& capture)
{
  return capture.tool.equal("disk_wear"_ctv);
}

static inline void prodigyKeepDiskWearCaptures(Vector<MachineToolCapture>& captures)
{
  Vector<MachineToolCapture> kept = {};
  for (const MachineToolCapture& capture : captures)
  {
    if (prodigyIsDiskWearCapture(capture)) kept.push_back(capture);
  }
  captures = std::move(kept);
}

static inline const MachineToolCapture *prodigyDiskWearCapture(const MachineDiskHardwareProfile& disk)
{
  for (const MachineToolCapture& capture : disk.captures)
  {
    if (prodigyIsDiskWearCapture(capture)) return &capture;
  }
  return nullptr;
}

static inline void prodigySetDiskWearCapture(MachineDiskHardwareProfile& disk, const MachineToolCapture& wear)
{
  for (MachineToolCapture& capture : disk.captures)
  {
    if (!prodigyIsDiskWearCapture(capture)) continue;
    capture = wear;
    return;
  }
  disk.captures.push_back(wear);
}

static inline void prodigyEncodeDiskWear(const MachineDiskWear& wear, String& text)
{
  text.snprintf<"readAtMs={itoa} usedPercent={itoa} writtenBytes={itoa} dailyBytes={itoa} daysLeft={itoa} soon={itoa} spareLow={itoa} unreliable={itoa} readOnly={itoa}"_ctv>(
      uint64_t(wear.readAtMs > 0 ? wear.readAtMs : 0), wear.usedPercent, wear.writtenBytes, wear.dailyBytes, wear.daysLeft,
      uint32_t(wear.soon), uint32_t(wear.spareLow), uint32_t(wear.unreliable), uint32_t(wear.readOnly));
}

// The figures only: applies and reason travel beside them.
static inline void prodigyDecodeDiskWear(std::string_view text, MachineDiskWear& wear)
{
  const auto field = [&](std::string_view name) -> uint64_t {
    const std::string key = std::string(name) + "=";
    size_t at = text.starts_with(key) ? 0 : text.find(" " + key);
    if (at == std::string_view::npos) return 0;
    at += key.size() + (at > 0);
    uint64_t value = 0;
    (void)std::from_chars(text.data() + at, text.data() + text.size(), value);
    return value;
  };
  wear.readAtMs = int64_t(field("readAtMs"));
  wear.usedPercent = uint32_t(field("usedPercent"));
  wear.writtenBytes = field("writtenBytes");
  wear.dailyBytes = field("dailyBytes");
  wear.daysLeft = uint32_t(field("daysLeft"));
  wear.soon = field("soon") != 0;
  wear.spareLow = field("spareLow") != 0;
  wear.unreliable = field("unreliable") != 0;
  wear.readOnly = field("readOnly") != 0;
}

static inline void prodigySetDiskWear(MachineDiskHardwareProfile& disk, const MachineDiskWear& wear)
{
  MachineToolCapture capture = {};
  capture.tool.assign("disk_wear"_ctv);
  capture.phase.assign("wear"_ctv);
  capture.attempted = wear.applies;
  capture.succeeded = wear.measured();
  capture.failure.assign(wear.reason);
  prodigyEncodeDiskWear(wear, capture.output);
  prodigySetDiskWearCapture(disk, capture);
}

// False when the Neuron has not read this disk (yet).
static inline bool prodigyDiskWear(const MachineDiskHardwareProfile& disk, MachineDiskWear& wear)
{
  wear = {};
  const MachineToolCapture *capture = prodigyDiskWearCapture(disk);
  if (capture == nullptr) return false;
  prodigyDecodeDiskWear({reinterpret_cast<const char *>(capture->output.data()), capture->output.size()}, wear);
  wear.applies = capture->attempted;
  wear.reason.assign(capture->failure);
  return true;
}

static inline bool prodigyDiskWearRead(const MachineHardwareProfile& hardware)
{
  return std::ranges::any_of(hardware.disks, [](const MachineDiskHardwareProfile& disk) { return prodigyDiskWearCapture(disk) != nullptr; });
}

// The disk that tells about this drive, whatever its device name became after a
// restart. Two disks can have one serial number: two parts of one drive, or
// drives whose maker gives all the same. Then the name counts.
static inline const MachineDiskHardwareProfile *prodigySameDrive(const MachineHardwareProfile& hardware, const MachineDiskHardwareProfile& disk)
{
  const MachineDiskHardwareProfile *same = nullptr;
  for (const MachineDiskHardwareProfile& other : hardware.disks)
  {
    if (!other.serial.equals(disk.serial) || !other.model.equals(disk.model)) continue;
    if (other.path.equals(disk.path)) return &other;
    if (same == nullptr && disk.serial.size() > 0) same = &other;
  }
  return same;
}

// Gives each drive in `to` what `from` knows about its wear. Without
// `replace`, only a drive that has no reading, or whose reading `from`
// outlasts. Answers whether any drive got one.
static inline bool prodigyCopyDiskWear(const MachineHardwareProfile& from, MachineHardwareProfile& to, bool replace)
{
  bool copied = false;
  MachineDiskWear before = {}, now = {};
  for (MachineDiskHardwareProfile& disk : to.disks)
  {
    const MachineDiskHardwareProfile *known = prodigySameDrive(from, disk);
    if (known == nullptr || !prodigyDiskWear(*known, before)) continue;
    if (!replace && prodigyDiskWear(disk, now) && !before.outlasts(now)) continue;
    prodigySetDiskWearCapture(disk, *prodigyDiskWearCapture(*known));
    copied = true;
  }
  return copied;
}

// Decimal units, like the drives' own ratings.
static inline void prodigyAppendDiskBytes(String& text, uint64_t bytes)
{
  if (bytes >= 1'000'000'000'000ULL) text.snprintf_add<"{itoa}.{itoa} TB"_ctv>(bytes / 1'000'000'000'000ULL, bytes / 100'000'000'000ULL % 10);
  else text.snprintf_add<"{itoa} GB"_ctv>(bytes / 1'000'000'000ULL);
}

// One line for people: "81% of its rated writes used, 512.3 TB written, 1.2 TB a day, about 95 days left".
static inline String prodigyDescribeDiskWear(const MachineDiskWear& wear)
{
  String text = {};
  if (!wear.applies)
  {
    text.snprintf<"not tracked, {}"_ctv>(wear.reason);
    return text;
  }
  if (!wear.measured())
  {
    text.snprintf<"unknown, {}"_ctv>(wear.reason);
    return text;
  }
  text.snprintf<"{itoa}% of its rated writes used"_ctv>(wear.usedPercent);
  if (wear.writtenBytes > 0)
  {
    text.append(", "_ctv);
    prodigyAppendDiskBytes(text, wear.writtenBytes);
    text.append(" written"_ctv);
  }
  if (wear.dailyBytes > 0)
  {
    text.append(", "_ctv);
    prodigyAppendDiskBytes(text, wear.dailyBytes);
    text.append(" a day"_ctv);
  }
  if (wear.daysLeft > 0) text.snprintf_add<", about {itoa} days left"_ctv>(wear.daysLeft);
  if (wear.spareLow) text.append(", the drive warns that its spare blocks run out"_ctv);
  if (wear.unreliable) text.append(", the drive warns that it is no longer reliable"_ctv);
  if (wear.readOnly) text.append(", the drive no longer accepts writes"_ctv);
  return text;
}

// An issue's detail holds only so much. Lists the entries that fit whole and
// says how many are left out.
static inline String prodigyListDiskWear(std::string text, const std::vector<std::string>& entries, std::string_view noun, std::string_view closing, uint32_t limit)
{
  const auto rest = [&](size_t left) {
    if (left == 0) return std::string();
    return (left == entries.size() ? "" : "; and ") + std::to_string(left) + (left == entries.size() ? " " : " more ") + std::string(noun) +
           (left == 1 ? "" : "s") + ", see clusterReport";
  };
  size_t shown = 0;
  for (const std::string& entry : entries)
  {
    const std::string longer = text + (shown > 0 ? "; " : "") + entry;
    if (longer.size() + rest(entries.size() - shown - 1).size() + closing.size() > limit) break;
    text = longer;
    ++shown;
  }
  return String(text + rest(entries.size() - shown) + std::string(closing));
}

static constexpr std::string_view prodigyReplaceMachineText = ". Replace the machine";

// The detail of a machine's issue about its drives, or empty when all is
// well. The operator app knows the issues by their first words.
static inline String prodigyDescribeDisksThatAre(bool (MachineDiskWear::*state)(void) const, std::string_view opening, const MachineHardwareProfile& hardware, uint32_t limit,
                                                 std::string_view closing)
{
  std::vector<std::string> drives;
  MachineDiskWear wear = {};
  for (const MachineDiskHardwareProfile& disk : hardware.disks)
  {
    if (!prodigyDiskWear(disk, wear) || !(wear.*state)()) continue;
    String drive = {};
    drive.snprintf<"{} has {}"_ctv>(disk.name, prodigyDescribeDiskWear(wear));
    drives.emplace_back(reinterpret_cast<const char *>(drive.data()), drive.size());
  }
  return drives.empty() ? String() : prodigyListDiskWear(std::string(opening), drives, "drive", closing, limit);
}

// `closing` says what happens to the machine.
static inline String prodigyDescribeWornDisks(const MachineHardwareProfile& hardware, uint32_t limit, std::string_view closing = prodigyReplaceMachineText)
{
  return prodigyDescribeDisksThatAre(&MachineDiskWear::worn, "Nearly worn out: ", hardware, limit, closing);
}

static inline String prodigyDescribeFailingDisks(const MachineHardwareProfile& hardware, uint32_t limit, std::string_view closing = prodigyReplaceMachineText)
{
  return prodigyDescribeDisksThatAre(&MachineDiskWear::failing, "Failing: ", hardware, limit, closing);
}

static inline bool prodigyDisksWornOrFailing(const MachineHardwareProfile& hardware)
{
  MachineDiskWear wear = {};
  return std::any_of(hardware.disks.begin(), hardware.disks.end(), [&](const MachineDiskHardwareProfile& disk) {
    return prodigyDiskWear(disk, wear) && (wear.worn() || wear.failing());
  });
}

// The drives of a machine that should tell their wear but do not, such as
// "10.0.0.5 sda, sdb". Empty when every drive tells, or has not been read yet.
static inline std::string prodigyDisksOfUnknownWear(const String& machine, const MachineHardwareProfile& hardware)
{
  std::string drives;
  MachineDiskWear wear = {};
  for (const MachineDiskHardwareProfile& disk : hardware.disks)
  {
    if (!prodigyDiskWear(disk, wear) || !wear.applies || wear.measured()) continue;
    if (drives.empty()) drives.assign(reinterpret_cast<const char *>(machine.data()), machine.size()).append(" ");
    else drives += ", ";
    drives.append(reinterpret_cast<const char *>(disk.name.data()), disk.name.size());
  }
  return drives;
}

// What an earlier issue said about one machine's drives, in that form.
static inline std::string prodigyUnknownWearOf(const String& machine, const String& detail)
{
  const std::string text(reinterpret_cast<const char *>(detail.data()), detail.size());
  const std::string name = std::string(reinterpret_cast<const char *>(machine.data()), machine.size()) + ' ';
  size_t at = text.find(": " + name);
  if (at == std::string::npos) at = text.find("; " + name);
  if (at == std::string::npos) return {};
  at += 2;
  return text.substr(at, std::min(text.find("; ", at), text.find(". Prodigy", at)) - at);
}

static inline bool prodigyUnknownWearLeavesOut(const String& detail)
{
  return std::string_view(reinterpret_cast<const char *>(detail.data()), detail.size()).find(", see clusterReport") != std::string_view::npos;
}

// "machines" has that text for each machine with such drives.
static inline String prodigyDescribeUnknownWear(std::vector<std::string> machines, uint32_t limit)
{
  std::ranges::sort(machines);
  return machines.empty() ? String() : prodigyListDiskWear("Unknown wear: ", machines, "machine", ". Prodigy can't warn before these drives wear out", limit);
}
