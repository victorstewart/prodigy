#pragma once

// Reads a drive's own wear figures on Linux. Every command here only reads a
// log page, so it is safe on a mounted drive; it needs root. Blocking: call it
// from a worker thread.

#include <algorithm>
#include <bitset>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <linux/nvme_ioctl.h>
#include <poll.h>
#include <scsi/sg.h>
#include <signal.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <prodigy/disk.wear.h>

// The commands one open drive answers. Tests put a recorded drive in its place.
class ProdigyDriveCommands {
public:

  virtual ~ProdigyDriveCommands() = default;
  virtual bool nvmeLog(uint8_t page, std::span<uint8_t> data) = 0;
  // How many bytes the drive sent, or -1 when it refused.
  virtual int scsi(std::span<const uint8_t> command, std::span<uint8_t> data) = 0;
};

class ProdigyBlockDrive final : public ProdigyDriveCommands {
  int fd = -1;

public:

  explicit ProdigyBlockDrive(const std::string& path) : fd(::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC)) {}
  ProdigyBlockDrive(const ProdigyBlockDrive&) = delete;
  ProdigyBlockDrive& operator=(const ProdigyBlockDrive&) = delete;
  ~ProdigyBlockDrive() override
  {
    if (fd >= 0) (void)::close(fd);
  }

  bool opened(void) const
  {
    return fd >= 0;
  }

  bool nvmeLog(uint8_t page, std::span<uint8_t> data) override
  {
    struct nvme_admin_cmd command = {};
    command.opcode = 0x02; // Get Log Page
    command.nsid = 0xffffffffu; // the whole drive
    command.addr = uint64_t(uintptr_t(data.data()));
    command.data_len = uint32_t(data.size());
    command.cdw10 = uint32_t(page) | (uint32_t(data.size() / 4 - 1) << 16);
    // The kernel's own timeout, 60 seconds: it resets the drive after that,
    // which must not hit one that is only busy.
    return ::ioctl(fd, NVME_IOCTL_ADMIN_CMD, &command) == 0;
  }

  int scsi(std::span<const uint8_t> command, std::span<uint8_t> data) override
  {
    uint8_t sense[32] = {};
    sg_io_hdr_t io = {};
    io.interface_id = 'S';
    io.dxfer_direction = SG_DXFER_FROM_DEV;
    io.cmdp = const_cast<uint8_t *>(command.data());
    io.cmd_len = uint8_t(command.size());
    io.dxferp = data.data();
    io.dxfer_len = uint32_t(data.size());
    io.sbp = sense;
    io.mx_sb_len = sizeof(sense);
    io.timeout = 60'000;
    return ::ioctl(fd, SG_IO, &io) == 0 && (io.info & SG_INFO_OK_MASK) == SG_INFO_OK ? int(data.size()) - io.resid : -1;
  }
};

static inline bool prodigyStartsWithAny(std::string_view text, std::initializer_list<std::string_view> prefixes)
{
  return std::ranges::any_of(prefixes, [&](std::string_view prefix) { return text.starts_with(prefix); });
}

static inline uint64_t prodigyDriveNumber(std::span<const uint8_t> data, size_t at, size_t bytes)
{
  uint64_t value = 0;
  for (size_t index = bytes; index > 0; --index) value = value << 8 | data[at + index - 1];
  return value;
}

// NVMe SMART / Health Information, log page 0x02.
static inline bool prodigyParseNVMeHealth(std::span<const uint8_t> log, MachineDiskWear& wear)
{
  constexpr uint64_t unitBytes = 512'000; // a "data unit" is 1000 blocks of 512 bytes
  const uint8_t warning = log[0], spare = log[3], spareThreshold = log[4];
  const uint64_t units = prodigyDriveNumber(log, 48, 8);
  // An emulated drive answers the command with nothing in it.
  if (spare == 0 && spareThreshold == 0 && units == 0 && prodigyDriveNumber(log, 128, 8) == 0) return false;
  wear.usedPercent = log[5];
  // The counter is 128 bits wide. No drive reaches the upper half.
  wear.writtenBytes = prodigyDriveNumber(log, 56, 8) != 0 || units > UINT64_MAX / unitBytes ? 0 : units * unitBytes;
  wear.spareLow = (warning & 0x01) != 0;
  wear.unreliable = (warning & 0x04) != 0;
  wear.readOnly = (warning & 0x08) != 0;
  return true;
}

// One 512-byte read through SCSI's ATA PASS-THROUGH (16).
static inline bool prodigyATARead(ProdigyDriveCommands& drive, uint8_t command, uint8_t feature, uint64_t address, std::span<uint8_t, 512> data)
{
  const bool extended = command == 0x2F; // READ LOG EXT
  const uint8_t cdb[16] = {
      0x85, uint8_t(4 << 1 | uint8_t(extended)), // PIO data-in
      0x0E, // from the drive, length in blocks of the sector count
      0, feature, 0, 1,
      uint8_t(address >> 24), uint8_t(address), uint8_t(address >> 32), uint8_t(address >> 8), uint8_t(address >> 40), uint8_t(address >> 16),
      0, command, 0};
  std::memset(data.data(), 0, data.size());
  return drive.scsi(cdb, data) == int(data.size());
}

static inline bool prodigyATALog(ProdigyDriveCommands& drive, uint8_t log, uint8_t page, std::span<uint8_t, 512> data)
{
  return prodigyATARead(drive, 0x2F, 0, uint64_t(log) | uint64_t(page) << 8, data);
}

// A statistic of one page of the Device Statistics log is eight bytes: the
// value, then flags of which bit 7 means supported and bit 6 valid.
static inline bool prodigyATAStatistic(std::span<const uint8_t> data, uint8_t page, size_t at, uint64_t& value)
{
  if (data[2] != page || (data[at + 7] & 0xC0) != 0xC0) return false;
  value = prodigyDriveNumber(data, at, 6);
  return true;
}

// Many SATA drives report the life that is left as the normalized value of a
// vendor attribute, from 100 down. The same attribute means something else at
// another maker, and some makers keep the normalized value at 100, so only
// makers that are known to count down are listed. An unknown drive says so; a
// wrong figure would hide a drive that wears out. This and the exceptions
// below come from the public smartctl reports of github.com/linuxhw/SMART.
struct ProdigyATALifeAttribute {
  std::string_view maker; // how the model name starts
  uint8_t attribute;
  uint8_t instead = 0; // of the first, on drives without it
  bool micron = false;
};

static constexpr ProdigyATALifeAttribute prodigyATALifeAttributes[] = {
    {"SAMSUNG", 177, 173}, {"Samsung", 177, 173}, {"MZ7", 177, 173},
    // Where Intel's drives have 245, their 233 counts something else.
    {"INTEL", 245, 233}, {"SOLIDIGM", 245, 233}, {"SSDSC2", 245},
    {"Micron", 202, 173, true}, {"MICRON", 202, 173, true}, {"MTFD", 202, 173, true}, {"Crucial", 202, 173, true}, {"CT", 202, 173, true},
    {"M4-CT", 202, 173, true}, {"C300-", 202, 173, true}, {"C400-", 202, 173, true}, {"FCCT", 202, 173, true}, {"ADATA SP920SS", 202, 173, true},
    {"XA", 231}, {"HFS", 231}};

// The answer to SMART READ DATA: 30 entries of 12 bytes, ID, flags{2}, value,
// worst, raw{6}, reserved.
static inline const uint8_t *prodigyATAAttribute(std::span<const uint8_t, 512> table, uint8_t attribute)
{
  for (size_t at = 2; attribute != 0 && at < 2 + 30 * 12; at += 12)
  {
    if (table[at] == attribute) return &table[at];
  }
  return nullptr;
}

static inline std::optional<uint32_t> prodigyATALifeUsed(std::span<const uint8_t, 512> table, const ProdigyATALifeAttribute& known, std::string_view model)
{
  // Micron's drives for Dell: 202 counts spare blocks there.
  if (known.micron && model.starts_with("MTFD") && prodigyATAAttribute(table, 245) != nullptr) return {};
  const uint8_t *entry = prodigyATAAttribute(table, known.attribute), *instead = prodigyATAAttribute(table, known.instead);
  // Samsung's drives for IBM and Lenovo: 177 tells how evenly the blocks are used.
  if (entry == nullptr || (known.attribute == 177 && instead != nullptr && prodigyATAAttribute(table, 231) != nullptr)) entry = instead;
  // Past the rated life, Micron goes on below 0, so from 255 down.
  if (entry == nullptr || (entry[3] > 100 && !known.micron)) return {};
  return uint8_t(100 - entry[3]);
}

// Whether the Percentage Used of the standard's statistics is a figure.
static inline bool prodigyATAStatisticIsWear(std::string_view model, std::string_view firmware, uint8_t usedPercent)
{
  // It is the most a drive can say. But drives with a SandForce controller,
  // sold under many names, and some others say it from the first day.
  if (usedPercent == 0xFF && !prodigyStartsWithAny(model, {"SanDisk", "SAMSUNG", "Samsung", "MZ"})) return false;
  // These count down, or tell how evenly the blocks are used.
  if (model.ends_with("-HP") && prodigyStartsWithAny(model, {"LITEON CV8-", "LITEON CVB-", "LITEON CVZ-", "SSSTC CV8-", "SSSTC CVB-", "SSSTC CVZ-"})) return false;
  return !firmware.starts_with("HDFE") && !(firmware.starts_with("A19") && model.find("3TG6-P") != std::string_view::npos);
}

// Whether that figure is the wear of the most used block alone, up to a
// hundred times the drive's own. Attribute 231 has the drive's. Controllers
// under many names, known by three attributes, and some of Kingston's.
static inline bool prodigyATAStatisticIsOneBlock(std::span<const uint8_t, 512> table, std::string_view model, std::string_view firmware)
{
  if (model.starts_with("KINGSTON S") && prodigyStartsWithAny(firmware, {"S3", "R0105A"})) return true;
  return std::ranges::all_of(std::initializer_list<uint8_t> {206, 207, 208}, [&](uint8_t attribute) {
    const uint8_t *entry = prodigyATAAttribute(table, attribute);
    return entry != nullptr && entry[3] == 200;
  });
}

// Why a drive's wear is not known, or empty when wear has it.
static constexpr std::string_view prodigyDriveTellsNoWear = "the drive does not report it";

static inline std::string_view prodigyReadATAWear(ProdigyDriveCommands& drive, uint32_t sectorBytes, MachineDiskWear& wear)
{
  constexpr uint8_t statistics = 0x04; // the log's address
  uint8_t data[512];
  if (!prodigyATARead(drive, 0xEC, 0, 0, data)) return MachineDiskWear::silent; // IDENTIFY DEVICE
  // Text comes swapped in pairs of bytes.
  const auto text = [&](size_t word, size_t end) {
    std::string out;
    for (size_t at = word * 2; at < end * 2; at += 2) out.append({char(data[at + 1]), char(data[at])});
    out.erase(0, out.find_first_not_of(' '));
    out.erase(out.find_last_not_of(std::string_view(" \0", 2)) + 1);
    return out;
  };
  const std::string firmware = text(23, 27), model = text(27, 47);
  // Word 84: the drive has log pages. Word 85: SMART is on.
  const bool logs = (prodigyDriveNumber(data, 84 * 2, 2) & 0xC020) == 0x4020, smart = (data[85 * 2] & 0x01) != 0;
  std::bitset<256> pages; // of the Device Statistics log
  if (logs)
  {
    // The directory has the number of pages of each log, and the log's own
    // page 0 lists the others. So a refused page is no drive without it.
    if (!prodigyATALog(drive, 0, 0, data)) return MachineDiskWear::silent;
    if (prodigyDriveNumber(data, statistics * 2, 2) != 0)
    {
      if (!prodigyATALog(drive, statistics, 0, data)) return MachineDiskWear::silent;
      for (size_t entry = 0; entry < data[8]; ++entry) pages.set(data[9 + entry]);
    }
  }
  uint64_t value = 0;
  std::optional<uint32_t> standard, own;
  if (pages[7])
  {
    // Solid State Device Statistics: Percentage Used Endurance Indicator.
    if (!prodigyATALog(drive, statistics, 7, data)) return MachineDiskWear::silent;
    if (prodigyATAStatistic(data, 7, 8, value) && prodigyATAStatisticIsWear(model, firmware, uint8_t(value))) standard = uint8_t(value);
  }
  uint64_t hours = UINT32_MAX;
  if (smart)
  {
    const auto life = std::ranges::find_if(prodigyATALifeAttributes, [&](const auto& known) { return model.starts_with(known.maker); });
    const bool listed = life != std::end(prodigyATALifeAttributes);
    uint8_t checksum = 0;
    const bool answered = prodigyATARead(drive, 0xB0, 0xD0, 0xC24F00, data); // SMART READ DATA
    for (uint8_t byte : data) checksum = uint8_t(checksum + byte);
    // Some obscure drives never get the checksum right.
    if (!answered || (listed && checksum != 0)) return MachineDiskWear::silent;
    if (listed)
    {
      own = prodigyATALifeUsed(data, *life, model);
      if (const uint8_t *entry = prodigyATAAttribute(data, 9); entry != nullptr) hours = prodigyDriveNumber({entry, 12}, 5, 4); // Power-on Hours
      // Micron's older drives have the statistic, but it says nothing.
      const auto is = [&](std::string_view name) { return model.find(name) != std::string::npos; };
      if (life->micron && (own || is("C300") || is("C400") || is("M500") || is("M510") || is("M550") || is("MX100") || is("SP920"))) standard.reset();
    }
    // Without 231 that figure stays: at worst it warns early.
    else if (prodigyATAStatisticIsOneBlock(data, model, firmware) && (own = prodigyATALifeUsed(data, {"", 231}, model))) standard.reset();
    // Phison's, such as Kingston's A400: 0 again once no life is left, which
    // the raw value of 231 tells.
    if (const uint8_t *left = prodigyATAAttribute(data, 231); left != nullptr && firmware.starts_with("SBF") && standard == 0u && prodigyDriveNumber({left, 12}, 5, 6) == 0) standard = 100;
  }
  if (!standard && !own) return prodigyDriveTellsNoWear;
  // Where two figures differ, one of them stands still.
  wear.usedPercent = std::max(standard.value_or(0), own.value_or(0));
  // General Statistics: Power-on Hours and Logical Sectors Written. Many
  // drives count the sectors in 32 bits and start over at 2.2 TB, and some
  // tell more than SATA can carry in their hours. Those don't tell.
  if (pages[1] && prodigyATALog(drive, statistics, 1, data) && prodigyATAStatistic(data, 1, 24, value))
  {
    constexpr double bytesPerHour = 3600 * 600e6;
    (void)prodigyATAStatistic(data, 1, 16, hours);
    if (hours != UINT32_MAX && value >> 32 != 0 && double(value) * sectorBytes <= double((hours & UINT32_MAX) + 1) * bytesPerHour)
      wear.writtenBytes = value * sectorBytes;
  }
  return {};
}

static inline std::string_view prodigyReadNVMeWear(ProdigyDriveCommands& drive, MachineDiskWear& wear)
{
  uint8_t log[512] = {};
  if (!drive.nvmeLog(0x02, log)) return MachineDiskWear::silent;
  return prodigyParseNVMeHealth(log, wear) ? std::string_view() : prodigyDriveTellsNoWear;
}

// SAS: LOG SENSE of the Solid State Media page (0x11), whose first parameter
// is the Percentage Used Endurance Indicator. Page 0 lists the drive's pages.
static inline std::string_view prodigyReadSCSIWear(ProdigyDriveCommands& drive, MachineDiskWear& wear)
{
  constexpr uint8_t media = 0x11;
  uint8_t data[4 + 64];
  const auto page = [&](uint8_t code) -> std::span<const uint8_t> {
    std::memset(data, 0, sizeof(data));
    const uint8_t cdb[10] = {0x4D, 0, uint8_t(0x40 | code), 0, 0, 0, 0, 0, uint8_t(sizeof(data)), 0};
    const int sent = drive.scsi(cdb, data);
    if (sent < 4 || (data[0] & 0x3F) != code) return {};
    return std::span<const uint8_t>(data).first(std::min<size_t>(size_t(sent), 4 + (size_t(data[2]) << 8 | data[3])));
  };
  const std::span<const uint8_t> pages = page(0);
  if (pages.empty()) return MachineDiskWear::silent;
  if (std::ranges::find(pages.subspan(4), media) == pages.end()) return prodigyDriveTellsNoWear;
  const std::span<const uint8_t> told = page(media);
  if (told.empty()) return MachineDiskWear::silent;
  if (told.size() < 12 || told[4] != 0 || told[5] != 1) return prodigyDriveTellsNoWear;
  wear.usedPercent = told[11];
  return {};
}

// One disk of the machine, and what reading it gave. A worker thread keeps it.
struct ProdigyDiskWearReading {
  std::string name, path, model, serial;
  MachineDiskKind kind = MachineDiskKind::unknown;
  MachineDiskBus bus = MachineDiskBus::unknown;
  uint32_t sectorBytes = 512;
  MachineDiskWear wear;

  static std::string text(const String& string)
  {
    return std::string(reinterpret_cast<const char *>(string.data()), string.size());
  }

  static ProdigyDiskWearReading of(const MachineDiskHardwareProfile& disk)
  {
    return {text(disk.name), text(disk.path), text(disk.model), text(disk.serial), disk.kind, disk.bus,
            disk.logicalSectorBytes != 0 ? disk.logicalSectorBytes : 512, {}};
  }

  bool isOf(const MachineDiskHardwareProfile& disk) const
  {
    return path == text(disk.path) && model == text(disk.model) && serial == text(disk.serial);
  }
};

// What a disk hangs on, by sysfs.
struct ProdigyDiskAttachment {
  bool present = false;
  bool device = false; // not made up by the kernel
  // What SCSI calls it: "ATA" for every SATA drive.
  std::string vendor;
  // The SCSI host's driver, and the disk's channel there.
  std::string driver;
  uint32_t channel = 0;
  // Another number after a swap, also under the same name.
  std::string sequence;

  static ProdigyDiskAttachment of(const std::string& disk)
  {
    const auto line = [](const std::string& path) {
      std::string text;
      std::ifstream file(path);
      std::getline(file, text);
      return text;
    };
    std::string block = "/sys/block/" + disk;
    std::replace(block.begin() + 11, block.end(), '/', '!');
    std::error_code failure;
    ProdigyDiskAttachment out = {};
    out.present = std::filesystem::exists(block, failure);
    out.device = std::filesystem::exists(block + "/device", failure);
    out.vendor = line(block + "/device/vendor");
    out.sequence = line(block + "/diskseq");
    // host:channel:target:LUN
    uint32_t host = 0;
    const std::string address = std::filesystem::read_symlink(block + "/device", failure).filename().string();
    if (std::sscanf(address.c_str(), "%u:%u:", &host, &out.channel) == 2)
      out.driver = line("/sys/class/scsi_host/host" + std::to_string(host) + "/proc_name");
    return out;
  }

  // A RAID controller shows volumes as disks, whatever kind it says they are.
  // Many server makers put their own name on it.
  bool volume(const std::string& model) const
  {
    return (driver == "megaraid_sas" && channel >= 2) || (driver == "aacraid" && channel == 0) || driver == "arcmsr" ||
           prodigyStartsWithAny(vendor, {"DELL", "Dell", "LSI", "AVAGO", "BROADCOM", "Adaptec", "AMCC", "3ware"}) ||
           prodigyStartsWithAny(model, {"PERC", "MegaRAID", "ServeRAID", "RAID ", "LOGICAL VOLUME", "Logical Volume"});
  }
};

// Whether to ask the drive at all. Sets why not.
static inline bool prodigyDiskTellsWear(ProdigyDiskWearReading& disk, const ProdigyDiskAttachment& attachment)
{
  const auto no = [&](bool applies, std::string_view reason) {
    disk.wear.applies = applies;
    disk.wear.reason.assign(reason);
    return false;
  };
  // A hypervisor or a cloud keeps these somewhere else. What they answer, if
  // anything, is made up.
  if ((attachment.present && !attachment.device) || prodigyStartsWithAny(disk.name, {"vd", "xvd"}) ||
      prodigyStartsWithAny(attachment.vendor, {"QEMU", "VMware", "Msft", "Google", "VBOX", "NUTANIX", "Nutanix", "XEN"}) ||
      prodigyStartsWithAny(disk.model, {"Amazon E", "nvme_card", "MSFT NVMe", "Microsoft NVMe", "QEMU", "VMware", "VBOX", "Virtual HDD"}))
    return no(false, "a virtual disk has no write limit of its own");
  if (disk.bus == MachineDiskBus::usb) return no(true, "a USB adapter hides it");
  if (attachment.volume(disk.model)) return no(true, "a RAID controller hides it");
  if (disk.kind == MachineDiskKind::hdd) return no(false, "a rotating disk has no write limit");
  return true;
}

// Asks each drive in a process of its own. A drive that hangs keeps whoever
// waits for it from ending, and Prodigy must be able to replace itself.
class ProdigyDiskWearReader {
public:

  // prodigy --disk-wear <path> <nvme|ata|scsi> <bytes of a sector> <seconds>
  static constexpr const char *mode = "--disk-wear";

  std::chrono::milliseconds patience = std::chrono::seconds(60);

  // Where a bundle has its libraries. An upgrade changes the environment.
  ProdigyDiskWearReader()
  {
    if (const char *path = std::getenv("LD_LIBRARY_PATH"); path != nullptr) libraryPath = std::string("LD_LIBRARY_PATH=") + path;
  }
  ProdigyDiskWearReader(const ProdigyDiskWearReader&) = delete;
  ProdigyDiskWearReader& operator=(const ProdigyDiskWearReader&) = delete;

  ~ProdigyDiskWearReader()
  {
    for (const auto& [name, drive] : drives)
      if (drive.asked >= 0) (void)::close(drive.asked);
  }

  void read(ProdigyDiskWearReading& disk)
  {
    read(disk, ProdigyDiskAttachment::of(disk.name));
  }

  void read(ProdigyDiskWearReading& disk, const ProdigyDiskAttachment& now)
  {
    // The hardware inventory, and with it the model and the serial number, is
    // from when Prodigy started. What the disk is was decided then, too.
    const ProdigyDiskAttachment& first = drives.try_emplace(disk.name, Drive {now}).first->second.first;
    if (!prodigyDiskTellsWear(disk, first)) return;
    if (!now.present) disk.wear.reason.assign("the drive is gone, restart Prodigy to read what replaced it"_ctv);
    else if (now.sequence != first.sequence) disk.wear.reason.assign("the drive was replaced or reconnected, restart Prodigy to read it"_ctv);
    else ask(disk, disk.name.starts_with("nvme") ? "nvme" : first.vendor.starts_with("ATA") ? "ata" : "scsi");
  }

  void ask(ProdigyDiskWearReading& disk, const char *protocol)
  {
    disk.wear.reason.assign(MachineDiskWear::silent);
    int& asked = drives[disk.name].asked;
    std::string text;
    if (asked >= 0 && !readAll(asked, std::chrono::milliseconds(0), text)) return;
    text.clear();
    if (!start(disk, protocol, asked) || !readAll(asked, patience, text)) return;
    const size_t end = text.find('\n');
    if (end == std::string::npos || !text.ends_with('\n') || end + 1 == text.size()) return;
    prodigyDecodeDiskWear(std::string_view(text).substr(end + 1), disk.wear);
    disk.wear.reason.assign(std::string_view(text).substr(0, end));
  }

  // The process that asks one drive. It prints the reason, then the figures.
  static int answer(int argc, char *argv[])
  {
    if (argc != 6 || !detach(uint32_t(std::strtoul(argv[5], nullptr, 10)))) return EXIT_FAILURE;
    const std::string_view protocol = argv[3];
    const uint32_t sectorBytes = uint32_t(std::strtoul(argv[4], nullptr, 10));
    MachineDiskWear wear = {};
    std::string_view reason = MachineDiskWear::silent;
    if (ProdigyBlockDrive drive(argv[2]); drive.opened())
      reason = protocol == "nvme" ? prodigyReadNVMeWear(drive, wear) : protocol == "ata" ? prodigyReadATAWear(drive, sectorBytes, wear) : prodigyReadSCSIWear(drive, wear);
    String figures = {};
    prodigyEncodeDiskWear(wear, figures);
    const std::string text = std::string(reason) + '\n' + std::string(reinterpret_cast<const char *>(figures.data()), figures.size()) + '\n';
    return ::write(STDOUT_FILENO, text.data(), text.size()) == ssize_t(text.size()) ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  // Goes on as a process that is no child of Prodigy's, which init reaps
  // however late it ends, also when Prodigy has replaced itself meanwhile.
  // It ends itself after that many seconds.
  static bool detach(uint32_t seconds)
  {
    const pid_t child = ::fork();
    if (child > 0) ::_exit(EXIT_SUCCESS);
    sigset_t alarm;
    (void)::sigemptyset(&alarm);
    (void)::sigaddset(&alarm, SIGALRM);
    (void)::signal(SIGALRM, SIG_DFL);
    (void)::sigprocmask(SIG_UNBLOCK, &alarm, nullptr);
    (void)::alarm(std::max(seconds, 1u));
    return child == 0;
  }

private:

  struct Drive {
    ProdigyDiskAttachment first;
    int asked = -1; // the answer of a process that has not ended yet
  };
  std::map<std::string, Drive> drives; // by device name
  std::string libraryPath;

  bool start(ProdigyDiskWearReading& disk, const char *protocol, int& asked)
  {
    int out[2] = {-1, -1};
    if (::pipe2(out, O_CLOEXEC) != 0) return false;
    std::string sectorBytes = std::to_string(disk.sectorBytes), seconds = std::to_string(std::chrono::ceil<std::chrono::seconds>(patience).count());
    char *arguments[] = {const_cast<char *>("prodigy"), const_cast<char *>(mode), disk.path.data(), const_cast<char *>(protocol), sectorBytes.data(), seconds.data(), nullptr};
    char *environment[] = {libraryPath.empty() ? nullptr : libraryPath.data(), nullptr};
    posix_spawn_file_actions_t actions;
    (void)::posix_spawn_file_actions_init(&actions);
    bool ready = ::posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO) == 0;
#ifdef __GLIBC__
    ready = ready && ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
#endif
    pid_t child = -1;
    ready = ready && ::posix_spawn(&child, "/proc/self/exe", &actions, nullptr, arguments, environment) == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    (void)::close(out[1]);
    // It only starts the process that asks.
    while (ready && ::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
    if (ready) asked = out[0];
    else (void)::close(out[0]);
    return ready;
  }

  // False when the process still holds the other end after that time. When it
  // has ended, closes this end.
  static bool readAll(int& fd, std::chrono::milliseconds wait, std::string& text)
  {
    const auto deadline = std::chrono::steady_clock::now() + wait;
    char buffer[1024];
    for (;;)
    {
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
      pollfd ready = {fd, POLLIN, 0};
      const int events = ::poll(&ready, 1, int(std::max<int64_t>(left, 0)));
      if (events < 0 && errno == EINTR) continue;
      if (events <= 0) return false;
      const ssize_t bytes = ::read(fd, buffer, sizeof(buffer));
      if (bytes > 0)
      {
        text.append(buffer, size_t(bytes));
        continue;
      }
      (void)::close(fd);
      fd = -1;
      return true;
    }
  }
};

// Two earlier readings of a drive, kept on the machine: the rate must be what
// this machine writes now, not what a former tenant wrote.
class ProdigyDiskWearHistory {
public:

  static constexpr int64_t dayMs = 24LL * 60 * 60 * 1000;
  static constexpr int64_t windowMs = 30 * dayMs;
  static constexpr int64_t shortestMs = 3 * dayMs;
  // One day of many writes, such as a restore, is no reason to warn.
  static constexpr int64_t warningMs = 7 * dayMs;

  struct Reading {
    int64_t atMs = 0;
    uint64_t writtenBytes = 0;
    uint32_t usedPercent = 0;
  };
  struct Drive {
    std::string id;
    Reading first, second;
    bool soon = false; // see MachineDiskWear
  };

  std::vector<Drive> drives;

  // One drive a line: the numbers, then its ID to the end of the line.
  void load(std::istream& file)
  {
    drives.clear();
    for (Drive drive; file >> drive.first.atMs >> drive.first.writtenBytes >> drive.first.usedPercent >> drive.second.atMs >>
                      drive.second.writtenBytes >> drive.second.usedPercent >> drive.soon && std::getline(file >> std::ws, drive.id);)
      drives.push_back(drive);
  }

  std::string text(void) const
  {
    std::string out;
    for (const Drive& drive : drives)
    {
      for (const Reading *reading : {&drive.first, &drive.second})
        out += std::to_string(reading->atMs) + ' ' + std::to_string(reading->writtenBytes) + ' ' + std::to_string(reading->usedPercent) + ' ';
      out += std::to_string(int(drive.soon)) + ' ' + drive.id + '\n';
    }
    return out;
  }

  // Works out the rate and the days left, and remembers the reading. Answers
  // whether the file is out of date.
  bool observe(const std::string& id, MachineDiskWear& wear)
  {
    const Reading now = {wear.readAtMs, wear.writtenBytes, wear.usedPercent};
    const auto known = std::ranges::find(drives, id, &Drive::id);
    // Start over when the clock or the drive's figure went back, or after a
    // long time off, whose days would hide what the machine writes now.
    if (known == drives.end() || !follows(known->first, now) || !follows(known->second, now) ||
        now.atMs - std::max(known->first.atMs, known->second.atMs) > windowMs + shortestMs)
    {
      (known == drives.end() ? drives.emplace_back() : *known) = {id, now, {}, false};
      return true;
    }
    forecast(known->first, now, wear);
    // The percentage moves in whole points, so the days left jump up and down.
    wear.soon = wear.daysLeft > 0 && wear.daysLeft <= (known->soon ? MachineDiskWear::soonDays * 3 / 2 : MachineDiskWear::soonDays) &&
        now.atMs - known->first.atMs >= warningMs;
    const bool changed = std::exchange(known->soon, wear.soon) != wear.soon;
    const Reading& last = known->second.atMs != 0 ? known->second : known->first;
    if (now.atMs - last.atMs < windowMs) return changed;
    if (known->second.atMs != 0) known->first = known->second;
    known->second = now;
    return true;
  }

private:

  static bool follows(const Reading& earlier, const Reading& now)
  {
    return earlier.atMs <= now.atMs && earlier.usedPercent <= now.usedPercent;
  }

  // Only the drive's own percentage says how fast its life goes: what a
  // written byte costs depends on the drive and on how it is written.
  static void forecast(const Reading& first, const Reading& now, MachineDiskWear& wear)
  {
    if (now.atMs - first.atMs < shortestMs) return;
    const double days = double(now.atMs - first.atMs) / double(dayMs);
    if (first.writtenBytes > 0 && now.writtenBytes > first.writtenBytes) wear.dailyBytes = uint64_t(double(now.writtenBytes - first.writtenBytes) / days);
    // One point more can be a single write.
    if (now.usedPercent < first.usedPercent + 2 || now.usedPercent >= 100) return;
    const double percentPerDay = double(now.usedPercent - first.usedPercent) / days;
    wear.daysLeft = uint32_t(std::clamp(double(100 - now.usedPercent) / percentPerDay, 1.0, 36'500.0));
  }
};

// Works out the forecast of every disk that was read. Answers whether the
// history is out of date.
static inline bool prodigyForecastDiskWear(std::vector<ProdigyDiskWearReading>& disks, ProdigyDiskWearHistory& history)
{
  bool changed = false;
  for (ProdigyDiskWearReading& disk : disks)
  {
    // Without a serial number of its own, a drive could be any other. One that
    // is listed twice, on two paths or in two parts, tells the same twice, but
    // for what is written in between.
    const auto near = [](uint64_t left, uint64_t right, uint64_t by) { return std::max(left, right) - std::min(left, right) <= by; };
    const auto twin = [&](const ProdigyDiskWearReading& other) { return other.wear.measured() && other.model == disk.model && other.serial == disk.serial; };
    const auto agrees = [&](const ProdigyDiskWearReading& other) {
      return !twin(other) || (near(other.wear.usedPercent, disk.wear.usedPercent, 1) && near(other.wear.writtenBytes, disk.wear.writtenBytes, 100'000'000'000));
    };
    if (!disk.wear.measured() || disk.serial.empty() || !std::ranges::all_of(disks, agrees)) continue;
    const ProdigyDiskWearReading& first = *std::ranges::find_if(disks, twin);
    if (&first == &disk) changed = history.observe(disk.model + ' ' + disk.serial, disk.wear) || changed;
    disk.wear.dailyBytes = first.wear.dailyBytes;
    disk.wear.daysLeft = first.wear.daysLeft;
    disk.wear.soon = first.wear.soon;
  }
  return changed;
}

static inline bool prodigyReadDiskWear(std::vector<ProdigyDiskWearReading>& disks, ProdigyDiskWearReader& reader, ProdigyDiskWearHistory& history, int64_t nowMs)
{
  for (ProdigyDiskWearReading& disk : disks)
  {
    reader.read(disk);
    disk.wear.readAtMs = nowMs;
  }
  return prodigyForecastDiskWear(disks, history);
}
