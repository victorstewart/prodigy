#pragma once

#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>

#include <prodigy/fleet.release.h>
#include <prodigy/mothership/mothership.tidesdb.inline.store.h>

// The entries Mothership has signed for the fleet (prodigy/fleet.release.h): one
// TidesDB store beside the cluster registry, owned by the Mothership daemon,
// with values kept inline. The clusters hold the same entries, so a Mothership
// that lost this store reads them back.
class MothershipFleetReleaseRegistry {
private:

  MothershipInlineTidesDB db;

  constexpr static auto entriesColumnFamily = "fleet_entries"_ctv;

  static String defaultPath(void)
  {
    String path = {};
    if (const char *overridePath = getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); overridePath && overridePath[0] != '\0')
      path.snprintf<"{}/fleet_releases"_ctv>(String(overridePath));
    else if (const char *home = getenv("HOME"); home && home[0] != '\0') path.snprintf<"{}/.prodigy/mothership/fleet_releases"_ctv>(String(home));
    else path.assign("/tmp/prodigy-mothership/fleet_releases"_ctv);
    return path;
  }

  String markerPath(void) const
  {
    String path = {};
    path.assign(db.path());
    path.append(".undelivered"_ctv);
    return path;
  }

  static bool fail(String *failure, const char *reason)
  {
    if (failure != nullptr) failure->assign(reason);
    return false;
  }

public:

  explicit MothershipFleetReleaseRegistry(const String& path = ""_ctv)
      : db(path.size() > 0 ? path : defaultPath(), TidesDB::Durability::inherit, registryColumnFamilies())
  {
  }

  static std::vector<std::string> registryColumnFamilies(void) { return {MothershipInlineTidesDBStore::text(entriesColumnFamily)}; }

  bool prepareStore(MothershipInlineTidesDBReport& report, bool forceRewrite, String *failure = nullptr)
  {
    return db.prepare(failure, forceRewrite, &report);
  }

  bool openStore(String *failure = nullptr)
  {
    return db.prepare(failure);
  }

  const String& path(void) const
  {
    return db.path();
  }

  // Whether a fleet release was ever made here. Costs one file lookup.
  bool used(void) const
  {
    String path = {};
    path.assign(db.path());
    return ::access(path.c_str(), F_OK) == 0;
  }

  bool list(Vector<ProdigySignedFleetEntry>& entries, String *failure = nullptr)
  {
    entries.clear();
    Vector<String> values = {};
    if (!db.listValues(entriesColumnFamily, values, failure)) return false;
    for (String& value : values)
    {
      const bool read = BitseryEngine::deserializeSafe(value, entries.emplace_back());
      Vault::secureClearString(value);
      if (!read) return fail(failure, "a stored fleet entry cannot be read");
    }
    return true;
  }

  // Refuses an entry that another command overtook, so that two operators do
  // not undo each other's change unseen.
  bool store(const Vector<ProdigySignedFleetEntry>& entries, String *failure = nullptr)
  {
    auto section = db.section();
    for (const ProdigySignedFleetEntry& sealed : entries)
    {
      ProdigyFleetEntry entry = {}, held = {};
      if (!BitseryEngine::deserializeSafe(sealed.bytes, entry)) return fail(failure, "the fleet entry cannot be read");
      String key = {}, value = {}, reason = {};
      key.assignItoa(entry.key());
      ProdigySignedFleetEntry existing = {};
      if (db.read(entriesColumnFamily, key, value, &reason))
      {
        const bool read = BitseryEngine::deserializeSafe(value, existing) && BitseryEngine::deserializeSafe(existing.bytes, held);
        const bool same = read && existing.bytes.equals(sealed.bytes);
        const bool overtaken = read && !same && held.fleetUUID == entry.fleetUUID && held.generation >= entry.generation;
        Vault::secureClearString(value);
        if (same) continue;
        if (overtaken) return fail(failure, "another command changed this application in the fleet at the same time; try again");
      }
      else if (!reason.equal("record not found"_ctv))
      {
        if (failure != nullptr) failure->assign(reason);
        return false;
      }
      ProdigySignedFleetEntry copy = sealed;
      value.clear();
      BitseryEngine::serialize(value, copy);
      const bool written = db.write(entriesColumnFamily, key, value, failure);
      Vault::secureClearString(value);
      Vault::secureClearString(copy.bytes);
      if (!written) return false;
    }
    return true;
  }

  // Whether a command left something that no cluster has yet, or the fleet has
  // changed since. Outside the store, so that every other command can tell
  // without opening it.
  bool remember(bool undelivered, String *failure = nullptr)
  {
    String marker = markerPath();
    if (!undelivered) return ::unlink(marker.c_str()) == 0 || errno == ENOENT || fail(failure, "the fleet releases' marker cannot be removed");
    const int fd = ::open(marker.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return fail(failure, "the fleet releases' marker cannot be written");
    ::close(fd);
    return true;
  }

  bool remembered(void) const
  {
    String marker = markerPath();
    return ::access(marker.c_str(), F_OK) == 0;
  }
};
