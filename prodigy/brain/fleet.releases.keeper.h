#pragma once

// Keeps the fleet's catalogue, this cluster's progress and the images it has not
// deployed yet durable on this Brain and the same on every other Brain of the
// cluster (BrainTopic::replicateFleetCatalogue), so that any of them can lead.
//
// Catalogue entries merge: they are signed and have a generation, so it does not
// matter which Brain has the newer one. Two Brains that meet tell each other
// what they hold and send what the other lacks. Progress, the list of kept
// images and what may be forgotten are the master's word.
//
// An operator's publish is answered once a majority of the Brains hold it. No
// other work waits for this.

#include <functional>
#include <map>
#include <memory>
#include <set>
#include <vector>

#include <prodigy/brain/fleet.releases.h>
#include <prodigy/fleet.release.store.h>

struct ProdigyFleetCatalogueSync {
  enum class Kind : uint8_t {
    have = 1,         // `versions`: every entry the sender holds; with `ask`, the receiver says the same
    entries = 2,      // entries the receiver lacks; the last part carries the rest
    stored = 3,       // everything up to `revision` of the receiver is durable at the sender
    imageRequest = 4, // `chunk` without bytes
    imageChunk = 5    // `chunk`; without bytes when the sender does not have it
  };

  Kind kind = Kind::have;
  Vector<ProdigyFleetEntryVersion> versions;
  bool ask = false;
  Vector<ProdigySignedFleetEntry> entries;
  bool last = false;
  uint64_t revision = 0;
  bool fromMaster = false;
  ProdigyFleetProgressRows progress;
  Vector<ProdigyFleetImage> images;
  Vector<uint32_t> forgotten;
  ProdigyFleetArtifactChunk chunk;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetCatalogueSync& sync)
{
  using Kind = ProdigyFleetCatalogueSync::Kind;
  serializer.value1b(sync.kind);
  if (sync.kind == Kind::have)
  {
    serializer.container(sync.versions, prodigyFleetCatalogueLimit, [](auto& nested, ProdigyFleetEntryVersion& version) { nested.object(version); });
    serializer.value1b(sync.ask);
  }
  else if (sync.kind == Kind::entries)
  {
    serializer.container(sync.entries, prodigyFleetCatalogueLimit, [](auto& nested, ProdigySignedFleetEntry& entry) { nested.object(entry); });
    serializer.value1b(sync.last);
    if (!sync.last) return;
    serializer.value8b(sync.revision);
    serializer.value1b(sync.fromMaster);
    if (!sync.fromMaster) return;
    serializer.object(sync.progress);
    serializer.container(sync.images, prodigyFleetCatalogueLimit, [](auto& nested, ProdigyFleetImage& image) { nested.object(image); });
    serializer.container4b(sync.forgotten, prodigyFleetCatalogueLimit);
  }
  else if (sync.kind == Kind::stored) serializer.value8b(sync.revision);
  else serializer.object(sync.chunk);
}

class ProdigyFleetReleaseKeeperHost {
public:

  struct Brain {
    uint128_t uuid = 0;
    bool capable = false; // connected, and it acknowledged ProdigyFleetCapability
  };

  virtual ~ProdigyFleetReleaseKeeperHost() = default;

  virtual int64_t nowMs(void) = 0;
  virtual bool master(void) = 0;
  // Every other Brain of this cluster, reachable or not.
  virtual void brains(std::vector<Brain>& others) = 0;
  // BrainTopic::replicateFleetCatalogue.
  virtual void sendCatalogue(uint128_t brainUUID, const String& body) = 0;
  // Runs `work` on the artifact worker, one after the other, and then
  // `completion` on the Ring. `bytes` is what the work holds in memory. False
  // when the worker has no room; neither runs then.
  virtual bool work(uint64_t bytes, std::function<void(void)> work, std::function<void(bool ran)> completion) = 0;
  // Where a deployment of this cluster stores the image on this Brain, if one
  // does.
  virtual bool deployedImage(const String& sha256, uint64_t bytes, String& path) = 0;
  // Whether that deployment would still have the image if the master were lost
  // now. Until then the kept copy, which every Brain has, must stay.
  virtual bool deployedImageOutlivesMaster(const String& sha256, uint64_t bytes) = 0;
};

class ProdigyFleetReleaseKeeper {
public:

  using Confirmation = std::function<void(bool confirmed)>;

  static constexpr int64_t confirmationWaitMs = 30'000;
  static constexpr int64_t retryMs = 5'000;
  static constexpr int64_t askAgainMs = 3'000;

private:

  struct Peer {
    bool ready = false; // it has said what it holds
    std::map<uint32_t, uint64_t> versions;
    uint64_t sent = 0;   // our revision it was last told
    uint64_t stored = 0; // our revision it holds durably
    // Its own revision that we are to confirm, once `after` of ours is durable.
    uint64_t owed = 0;
    uint64_t owedAfter = 0;
    int64_t askedAtMs = 0; // when it was last asked what it holds, or told something
  };

  struct Waiting {
    uint64_t revision = 0;
    int64_t deadlineMs = 0;
    Confirmation done;
  };

  struct Copy {
    ProdigyFleetImage image;
    uint128_t from = 0;
    String bytes;
    int64_t deadlineMs = 0;
    bool storing = false;
  };

  ProdigyFleetReleaseKeeperHost& host;
  ProdigyFleetReleases& releases;
  std::shared_ptr<ProdigyFleetReleaseStore> store;
  std::shared_ptr<bool> alive = std::make_shared<bool>(true);

  std::unique_ptr<ProdigyFleetReleaseStore::Contents> found; // on disk at startup, until the fleet is known
  bool restored = false;
  bool inFleet = false;

  uint64_t revision = 1;
  uint64_t durable = 0;
  bool writing = false;
  int64_t writeAtMs = 0;
  std::map<uint32_t, uint64_t> written; // generation of each entry on disk, 0 for one that is not the catalogue's
  std::map<uint16_t, ProdigyFleetReleaseProgress> writtenRows;
  std::set<uint32_t> secrets;   // that the catalogue held at the last change
  std::set<uint32_t> forgotten; // that it has dropped since this Brain started

  Vector<ProdigyFleetImage> images; // kept here
  Vector<ProdigyFleetImage> wanted; // what the master keeps
  Copy copy;

  std::map<uint128_t, Peer> peers;
  std::vector<Waiting> waiting;
  bool settling = false;

  static bool contains(const Vector<ProdigyFleetImage>& list, const String& sha256, uint64_t bytes)
  {
    for (const ProdigyFleetImage& image : list)
      if (image.sha256.equals(sha256) && image.bytes == bytes) return true;
    return false;
  }

  void send(uint128_t brainUUID, ProdigyFleetCatalogueSync& sync)
  {
    String body = {};
    BitseryEngine::serialize(body, sync);
    host.sendCatalogue(brainUUID, body);
    Vault::secureClearString(body);
  }

  void sendHave(uint128_t brainUUID, bool ask = false)
  {
    ProdigyFleetCatalogueSync sync = {};
    sync.ask = ask;
    releases.catalogue.versions(sync.versions);
    send(brainUUID, sync);
  }

  // Everything the other Brain lacks, and what the master says.
  void sendNews(uint128_t brainUUID, Peer& peer)
  {
    ProdigyFleetCatalogueSync sync = {};
    sync.kind = ProdigyFleetCatalogueSync::Kind::entries;
    uint64_t size = 0;
    for (const auto& [key, held] : releases.catalogue.entries)
    {
      uint64_t& theirs = peer.versions[key];
      if (theirs >= held->entry.generation) continue;
      theirs = held->entry.generation;
      if (size != 0 && size + held->sealed.bytes.size() > ProdigyFleetCatalogueEntries::softBytes)
      {
        send(brainUUID, sync);
        sync.entries.clear();
        size = 0;
      }
      size += held->sealed.bytes.size();
      sync.entries.push_back(held->sealed);
    }
    sync.last = true;
    sync.revision = revision;
    sync.fromMaster = host.master();
    if (sync.fromMaster)
    {
      for (const auto& [applicationID, row] : releases.progress) sync.progress.rows.push_back(row);
      sync.images = images;
      for (uint32_t key : forgotten) sync.forgotten.push_back(key);
    }
    else if (sync.entries.empty() && size == 0) return;
    peer.sent = revision;
    peer.askedAtMs = host.nowMs();
    send(brainUUID, sync);
  }

  // A frame can be lost with its stream, or refused by a stream that is full.
  // Who has not confirmed what it was told is asked what it holds, and then
  // told again.
  void askAgain(void)
  {
    if (!restored || !inFleet) return;
    std::vector<ProdigyFleetReleaseKeeperHost::Brain> others;
    host.brains(others);
    for (const auto& brain : others)
    {
      auto found = peers.find(brain.uuid);
      if (!brain.capable || found == peers.end()) continue;
      Peer& peer = found->second;
      if ((peer.ready && peer.stored >= peer.sent) || host.nowMs() - peer.askedAtMs < askAgainMs) continue;
      peer.askedAtMs = host.nowMs();
      sendHave(brain.uuid, true);
    }
  }

  void broadcast(void)
  {
    std::vector<ProdigyFleetReleaseKeeperHost::Brain> others;
    host.brains(others);
    for (const auto& brain : others)
      if (auto peer = peers.find(brain.uuid); brain.capable && peer != peers.end() && peer->second.ready && peer->second.sent != revision)
        sendNews(brain.uuid, peer->second);
  }

  void change(ProdigyFleetReleaseStore::Change& change)
  {
    const auto& entries = releases.catalogue.entries;
    for (const auto& [key, held] : entries)
    {
      auto it = written.find(key);
      if (it == written.end() || it->second != held->entry.generation) change.put.emplace(key, held->sealed);
    }
    for (const auto& [key, _] : written)
      if (!entries.contains(key)) change.removed.push_back(key);
    change.hasRows = !(releases.progress == writtenRows);
    if (change.hasRows)
      for (const auto& [applicationID, row] : releases.progress) change.progress.rows.push_back(row);
  }

  void write(void)
  {
    if (writing || !restored || durable == revision || host.nowMs() < writeAtMs) return;
    auto next = std::make_shared<ProdigyFleetReleaseStore::Change>();
    change(*next);
    if (next->empty())
    {
      durable = revision;
      return;
    }
    const uint64_t writes = revision;
    std::map<uint32_t, uint64_t> nowWritten;
    for (const auto& [key, held] : releases.catalogue.entries) nowWritten.emplace(key, held->entry.generation);
    uint64_t bytes = 64 * 1024;
    for (const auto& [key, entry] : next->put) bytes += 3 * entry.bytes.size();
    auto ok = std::make_shared<bool>(false);
    auto failure = std::make_shared<String>();
    const std::weak_ptr<bool> lifetime = alive;
    writing = true;
    const bool admitted = host.work(bytes, [store = store, next, ok, failure] { *ok = store->save(*next, failure.get()); },
                                    [this, lifetime, ok, failure, writes, nowWritten = std::move(nowWritten), rows = releases.progress](bool ran) mutable {
      if (lifetime.expired()) return;
      writing = false;
      if (ran && *ok)
      {
        written = std::move(nowWritten);
        writtenRows = std::move(rows);
        durable = writes;
      }
      else
      {
        // What is on disk is unknown now, so the next write is a whole one.
        for (auto& [key, generation] : written) generation = 0;
        for (const auto& [key, _] : nowWritten) written.try_emplace(key, 0);
        writtenRows.clear();
        writeAtMs = host.nowMs() + retryMs;
        basics_log("fleet catalogue write failed: %s\n", failure->c_str());
      }
      settle();
    });
    if (!admitted)
    {
      writing = false;
      writeAtMs = host.nowMs() + retryMs / 10;
    }
  }

  bool holdsWanted(void)
  {
    for (const ProdigyFleetImage& image : wanted)
      if (!holdsImage(image.sha256, image.bytes)) return false;
    return true;
  }

  bool confirmed(uint64_t wantedRevision)
  {
    if (durable < wantedRevision) return false;
    std::vector<ProdigyFleetReleaseKeeperHost::Brain> others;
    host.brains(others);
    uint32_t holding = 1;
    for (const auto& brain : others)
      if (auto peer = peers.find(brain.uuid); peer != peers.end() && peer->second.stored >= wantedRevision) ++holding;
    return holding > (others.size() + 1) / 2;
  }

  // Does and answers what has become possible.
  void settle(void)
  {
    if (settling) return;
    settling = true;
    write();
    for (auto& [uuid, peer] : peers)
    {
      if (peer.owed == 0 || durable < peer.owedAfter || !holdsWanted()) continue;
      ProdigyFleetCatalogueSync sync = {};
      sync.kind = ProdigyFleetCatalogueSync::Kind::stored;
      sync.revision = std::exchange(peer.owed, 0);
      send(uuid, sync);
    }
    std::vector<Waiting> done;
    for (size_t index = 0; index < waiting.size();)
    {
      const bool ok = confirmed(waiting[index].revision) && host.master();
      if (!ok && host.nowMs() < waiting[index].deadlineMs && host.master())
      {
        ++index;
        continue;
      }
      waiting[index].revision = ok; // now the answer
      done.push_back(std::move(waiting[index]));
      waiting.erase(waiting.begin() + index);
    }
    settling = false;
    for (Waiting& entry : done) entry.done(entry.revision != 0);
  }

  void bump(void)
  {
    ++revision;
    forgotten.insert(secrets.begin(), secrets.end());
    secrets.clear();
    for (const auto& [key, _] : releases.catalogue.entries)
    {
      if (key >> 16 != uint32_t(ProdigyFleetEntryKind::release)) secrets.insert(key);
      forgotten.erase(key);
    }
    broadcast();
    settle();
  }

  // ---- images ----

  void requestCopy(void)
  {
    ProdigyFleetCatalogueSync sync = {};
    sync.kind = ProdigyFleetCatalogueSync::Kind::imageRequest;
    sync.chunk.sha256.assign(copy.image.sha256);
    sync.chunk.offset = copy.bytes.size();
    copy.deadlineMs = host.nowMs() + 4 * retryMs;
    send(copy.from, sync);
  }

  // A follower copies what the master keeps, one image at a time.
  void copyNext(void)
  {
    if (copy.storing || (copy.from != 0 && host.nowMs() < copy.deadlineMs)) return;
    const uint128_t from = master;
    copy = {};
    if (from == 0 || host.master()) return;
    for (const ProdigyFleetImage& image : wanted)
    {
      if (holdsImage(image.sha256, image.bytes)) continue;
      copy.image = image;
      copy.from = from;
      copy.bytes.reserve(image.bytes);
      requestCopy();
      return;
    }
  }

  void receiveChunk(uint128_t brainUUID, const ProdigyFleetArtifactChunk& chunk)
  {
    if (copy.storing || copy.from != brainUUID || !chunk.sha256.equals(copy.image.sha256) || chunk.offset != copy.bytes.size()) return;
    // One that the master no longer has is asked for again when the time is up,
    // unless its next word says that nobody needs it.
    if (chunk.bytes.empty() || chunk.bytes.size() > copy.image.bytes - copy.bytes.size()) return;
    copy.bytes.append(chunk.bytes);
    if (copy.bytes.size() < copy.image.bytes) return requestCopy();
    copy.storing = true;
    const std::weak_ptr<bool> lifetime = alive;
    String sha256 = {};
    sha256.assign(copy.image.sha256);
    keepImage(sha256, std::move(copy.bytes), [this, lifetime](bool ok, const String&) {
      if (lifetime.expired()) return;
      copy.storing = false;
      if (!ok) copy.deadlineMs = host.nowMs() + retryMs;
      else
      {
        copy = {};
        copyNext();
      }
    });
  }

  void sendChunk(uint128_t brainUUID, const ProdigyFleetArtifactChunk& request)
  {
    auto sync = std::make_shared<ProdigyFleetCatalogueSync>();
    sync->kind = ProdigyFleetCatalogueSync::Kind::imageChunk;
    sync->chunk.sha256.assign(request.sha256);
    sync->chunk.offset = request.offset;
    uint64_t size = 0;
    for (const ProdigyFleetImage& image : images)
      if (image.sha256.equals(request.sha256)) size = image.bytes;
    if (request.offset >= size) return send(brainUUID, *sync);
    const std::weak_ptr<bool> lifetime = alive;
    readImage(request.sha256, size, request.offset, std::min<uint64_t>(ProdigyFleetArtifactChunk::maximumBytes, size - request.offset),
              [this, lifetime, brainUUID, sync](bool ok, String&& part) {
                if (lifetime.expired() || !ok) return;
                sync->chunk.bytes = std::move(part);
                send(brainUUID, *sync);
              });
  }

  void discard(const Vector<String>& digests)
  {
    if (digests.empty()) return;
    // One that stays on disk is only space, and found again at the next start.
    (void)host.work(1024, [store = store, digests] { (void)store->removeImages(digests); }, [](bool) {});
  }

  uint128_t master = 0; // the Brain whose word `wanted` is

  void restore(void)
  {
    if (restored || found == nullptr) return;
    Vector<ProdigySignedFleetEntry> entries;
    for (const auto& [key, entry] : found->entries) entries.push_back(entry);
    const auto contents = std::move(found);
    restored = true;
    (void)releases.mergeFromBrain(entries, releases.progress.empty() ? &contents->progress.rows : nullptr);
    for (const auto& [key, entry] : contents->entries)
    {
      auto held = releases.catalogue.entries.find(key);
      written[key] = held != releases.catalogue.entries.end() && held->second->sealed.bytes.equals(entry.bytes) ? held->second->entry.generation : 0;
    }
    for (const ProdigyFleetReleaseProgress& row : contents->progress.rows) writtenRows.insert_or_assign(row.applicationID, row);
    bump();
  }

public:

  ProdigyFleetReleaseKeeper(ProdigyFleetReleaseKeeperHost& brain, ProdigyFleetReleases& catalogue, std::shared_ptr<ProdigyFleetReleaseStore> directory)
      : host(brain), releases(catalogue), store(std::move(directory)) {}

  ProdigyFleetReleaseKeeper(const ProdigyFleetReleaseKeeper&) = delete;
  ProdigyFleetReleaseKeeper& operator=(const ProdigyFleetReleaseKeeper&) = delete;

  // What was on disk when this Brain started. `inFleet` says whether the Brain
  // knows its fleet already, without which no entry can be checked.
  void start(ProdigyFleetReleaseStore::Contents&& contents, bool member)
  {
    inFleet = member;
    if (contents.damaged != 0) basics_log("fleet catalogue: %u stored files could not be read\n", unsigned(contents.damaged));
    images = std::move(contents.images);
    found = std::make_unique<ProdigyFleetReleaseStore::Contents>(std::move(contents));
    if (inFleet) restore();
  }

  // The Brain learned its fleet, or that it is in none.
  void fleetChanged(bool now)
  {
    inFleet = now;
    if (!inFleet) return;
    restore();
    for (auto& [uuid, peer] : peers) sendHave(uuid);
  }

  // The catalogue or the progress changed.
  void changed(void)
  {
    bump();
  }

  // Another Brain of this cluster acknowledged ProdigyFleetCapability. It may
  // have spoken first.
  void brainReady(uint128_t brainUUID)
  {
    peers.try_emplace(brainUUID);
    if (inFleet) sendHave(brainUUID);
  }

  // Its connection ended.
  void brainGone(uint128_t brainUUID)
  {
    peers.erase(brainUUID);
    if (copy.from == brainUUID && !copy.storing) copy = {};
  }

  // BrainTopic::replicateFleetCatalogue. False when it cannot be read.
  bool receive(uint128_t brainUUID, const String& body)
  {
    ProdigyFleetCatalogueSync sync = {};
    if (!BitseryEngine::deserializeSafe(body, sync)) return false;
    Peer& peer = peers[brainUUID];
    switch (sync.kind)
    {
      case ProdigyFleetCatalogueSync::Kind::have:
        peer.ready = true;
        peer.versions.clear();
        for (const ProdigyFleetEntryVersion& version : sync.versions) peer.versions[version.key] = version.generation;
        if (sync.ask) sendHave(brainUUID);
        sendNews(brainUUID, peer);
        return true;
      case ProdigyFleetCatalogueSync::Kind::entries:
        {
          // This Brain does not know of the fleet yet and could check nothing.
          // Unconfirmed, it is told again.
          if (!inFleet) return true;
          const bool follows = sync.last && sync.fromMaster && !host.master();
          bool changed = releases.mergeFromBrain(sync.entries, follows ? &sync.progress.rows : nullptr);
          for (const ProdigySignedFleetEntry& sealed : sync.entries)
          {
            ProdigyFleetEntry entry = {};
            if (!BitseryEngine::deserializeSafe(sealed.bytes, entry)) continue;
            uint64_t& theirs = peer.versions[entry.key()];
            theirs = std::max(theirs, entry.generation);
          }
          if (follows)
          {
            changed = releases.forgetWithMaster(sync.forgotten) || changed;
            master = brainUUID;
            wanted = std::move(sync.images);
            Vector<String> dropped;
            for (uint32_t index = 0; index < images.size();)
            {
              if (contains(wanted, images[index].sha256, images[index].bytes))
              {
                ++index;
                continue;
              }
              dropped.push_back(images[index].sha256);
              images.erase(images.begin() + index);
            }
            discard(dropped);
          }
          if (changed) bump();
          if (sync.last)
          {
            peer.owed = sync.revision;
            peer.owedAfter = revision;
          }
          copyNext();
          settle();
          return true;
        }
      case ProdigyFleetCatalogueSync::Kind::stored:
        peer.stored = std::max(peer.stored, std::min(sync.revision, revision));
        settle();
        return true;
      case ProdigyFleetCatalogueSync::Kind::imageRequest:
        sendChunk(brainUUID, sync.chunk);
        return true;
      case ProdigyFleetCatalogueSync::Kind::imageChunk:
        receiveChunk(brainUUID, sync.chunk);
        return true;
    }
    return false;
  }

  // Calls back with true once a majority of the Brains hold durably all that
  // this one, the master, holds now, or with false when that takes too long.
  void confirm(Confirmation done)
  {
    waiting.push_back({revision, host.nowMs() + confirmationWaitMs, std::move(done)});
    // A Brain that was told by an earlier master is told again, so that it
    // answers this one.
    broadcast();
    settle();
  }

  void tick(void)
  {
    askAgain();
    copyNext();
    settle();
  }

  // ---- images, for ProdigyFleetReleasesHost ----

  bool holdsImage(const String& sha256, uint64_t bytes)
  {
    String path = {};
    return contains(images, sha256, bytes) || host.deployedImage(sha256, bytes, path);
  }

  void readImage(const String& sha256, uint64_t size, uint64_t offset, uint64_t bytes, std::function<void(bool, String&&)> completion)
  {
    String path = {};
    if (contains(images, sha256, size)) path = store->imagePath(sha256);
    else if (!host.deployedImage(sha256, size, path)) return completion(false, {});
    auto output = std::make_shared<String>();
    auto ok = std::make_shared<bool>(false);
    auto finish = std::make_shared<std::function<void(bool, String&&)>>(std::move(completion));
    if (!host.work(bytes + 1024, [path, offset, bytes, output, ok] { *ok = ProdigyFleetReleaseStore::readImage(path, offset, bytes, *output); },
                   [output, ok, finish](bool ran) { (*finish)(ran && *ok, std::move(*output)); }))
      (*finish)(false, {});
  }

  void keepImage(const String& sha256, String&& image, std::function<void(bool, const String&)> completion)
  {
    auto owned = std::make_shared<String>(std::move(image));
    auto failure = std::make_shared<String>();
    auto ok = std::make_shared<bool>(false);
    auto finish = std::make_shared<std::function<void(bool, const String&)>>(std::move(completion));
    ProdigyFleetImage entry = {};
    entry.sha256.assign(sha256);
    entry.bytes = owned->size();
    const std::weak_ptr<bool> lifetime = alive;
    if (!host.work(owned->size() + 1024, [store = store, owned, failure, ok, entry] { *ok = store->saveImage(entry.sha256, *owned, failure.get()); },
                   [this, lifetime, failure, ok, finish, entry](bool ran) {
                     if (lifetime.expired()) return;
                     const bool kept = ran && *ok;
                     if (kept && !contains(images, entry.sha256, entry.bytes))
                     {
                       images.push_back(entry);
                       if (host.master()) bump();
                     }
                     if (!kept && failure->empty()) failure->assign("the artifact worker failed"_ctv);
                     (*finish)(kept, *failure);
                     settle();
                   }))
      (*finish)(false, "the artifact worker is busy"_ctv);
  }

  // The master drops the images that no release of the catalogue needs, and
  // those that a deployment stores for good by now. The followers do as it does.
  void keepOnlyImages(const Vector<String>& needed)
  {
    Vector<String> dropped;
    for (uint32_t index = 0; index < images.size();)
    {
      bool keep = false;
      for (const String& sha256 : needed) keep = keep || sha256.equals(images[index].sha256);
      if (keep && !host.deployedImageOutlivesMaster(images[index].sha256, images[index].bytes))
      {
        ++index;
        continue;
      }
      dropped.push_back(images[index].sha256);
      images.erase(images.begin() + index);
    }
    if (dropped.empty()) return;
    discard(dropped);
    bump();
  }
};
