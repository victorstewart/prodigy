#pragma once

#include <networking/includes.h>

#include <cstdlib>

// The one definition of where container artifacts live.  Every product path
// into the app store (/containers/store) or the system store
// (/containers/system-store) derives from this class; no other product file
// names either directory.
//
// The process-wide roots default to the production layout and production never
// changes them.  A unit test's main() points them at a private mkdtemp
// directory before anything touches the store, so tests never reach the
// host's /containers.  Set them only while no store work is in flight: worker
// threads read them without synchronization.
class ContainerStoreRoot {
public:

  // A machine's production layout.  Remote install and removal scripts
  // describe a target machine with these, never with this process's roots.
  static constexpr auto productionApp = "/containers/store"_ctv;
  static constexpr auto productionSystem = "/containers/system-store"_ctv;

  static const String& app(void)
  {
    return processApp;
  }

  static const String& system(void)
  {
    return processSystem;
  }

  // Returns "<app root>/<name>" for an entry directly in the app store.
  static String appEntry(const String& name)
  {
    String path = {};
    path.assign(processApp);
    if (path.size() == 0 || path[path.size() - 1] != '/')
    {
      path.append('/');
    }
    path.append(name);
    return path;
  }

  // Fails closed: an empty or relative root would resolve store paths outside
  // any store, so the process aborts rather than run with one.
  static void set(const String& appRoot, const String& systemRoot)
  {
    // Copy first: either argument may be one of the current roots.
    String nextApp = {};
    nextApp.assign(appRoot);
    String nextSystem = {};
    nextSystem.assign(systemRoot);
    requireAbsolute(nextApp);
    requireAbsolute(nextSystem);
    processApp.assign(nextApp);
    processSystem.assign(nextSystem);
    if (processApp != nextApp || processSystem != nextSystem)
    {
      std::abort();
    }
  }

  static void restoreProduction(void)
  {
    set(String(productionApp), String(productionSystem));
  }

private:

  static void requireAbsolute(String& root)
  {
    if (root.size() < 2 || root[0] != '/')
    {
      std::abort();
    }
  }

  // Owned copies: a String built directly from a `_ctv` is a read-only view
  // that a later assign() cannot overwrite.
  static String owned(const String& view)
  {
    String copy = {};
    copy.assign(view);
    return copy;
  }

  static inline String processApp = owned(String(productionApp));
  static inline String processSystem = owned(String(productionSystem));
};
