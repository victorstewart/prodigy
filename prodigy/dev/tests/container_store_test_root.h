#pragma once

#include <prodigy/container.store.root.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>
#include <unistd.h>

// A unit test never touches the host's /containers.  Its main() calls
// ContainerStoreTestRoot::install() before anything reaches the container
// store: the process-wide app and system roots move to a fresh mkdtemp
// directory, which is removed when the process exits.
class ContainerStoreTestRoot {
public:

  static bool install(void)
  {
    if (base().empty() == false) return true;
    const char *tmp = std::getenv("TMPDIR");
    std::string pattern = (tmp && tmp[0]) ? tmp : "/tmp";
    pattern.append("/prodigy-container-store-XXXXXX");
    char *created = ::mkdtemp(pattern.data());
    if (created == nullptr)
    {
      std::fprintf(stderr, "container store test root: mkdtemp failed\n");
      return false;
    }
    base().assign(created);
    owner() = ::getpid();
    std::error_code error = {};
    std::filesystem::create_directories(std::filesystem::path(base()) / "store", error);
    if (error)
    {
      std::fprintf(stderr, "container store test root: cannot create %s/store\n", base().c_str());
      remove();
      return false;
    }
    ContainerStoreRoot::set(String((base() + "/store").c_str()), String((base() + "/system-store").c_str()));
    std::atexit(remove);
    return true;
  }

  // The private directory that holds this process's app and system stores.
  static const std::string& path(void)
  {
    return base();
  }

private:

  static std::string& base(void)
  {
    static std::string value = {};
    return value;
  }

  static pid_t& owner(void)
  {
    static pid_t value = 0;
    return value;
  }

  // A forked child that exits must not remove its parent's store.
  static void remove(void)
  {
    if (base().empty() || owner() != ::getpid()) return;
    ContainerStoreRoot::restoreProduction();
    std::error_code error = {};
    std::filesystem::remove_all(std::filesystem::path(base()), error);
    base().clear();
  }
};

// Points the process-wide roots at another directory for one scope, then
// restores the roots it replaced.  Use only while no store work is in flight.
class ScopedContainerStoreRoot {
public:

  explicit ScopedContainerStoreRoot(const String& appRoot)
  {
    previousApp.assign(ContainerStoreRoot::app());
    previousSystem.assign(ContainerStoreRoot::system());
    ContainerStoreRoot::set(absolute(appRoot), previousSystem);
  }

  ScopedContainerStoreRoot(const String& appRoot, const String& systemRoot)
  {
    previousApp.assign(ContainerStoreRoot::app());
    previousSystem.assign(ContainerStoreRoot::system());
    ContainerStoreRoot::set(absolute(appRoot), absolute(systemRoot));
  }

  ~ScopedContainerStoreRoot()
  {
    ContainerStoreRoot::set(previousApp, previousSystem);
  }

  ScopedContainerStoreRoot(const ScopedContainerStoreRoot&) = delete;
  ScopedContainerStoreRoot& operator=(const ScopedContainerStoreRoot&) = delete;

private:

  // Fixtures often name a directory relative to the working directory; the
  // process-wide roots are always absolute.
  static String absolute(const String& root)
  {
    const std::string text(reinterpret_cast<const char *>(root.data()), root.size());
    std::error_code error = {};
    const std::filesystem::path resolved = std::filesystem::absolute(std::filesystem::path(text), error);
    String path = {};
    path.assign(error ? text.c_str() : resolved.c_str());
    return path;
  }

  String previousApp = {};
  String previousSystem = {};
};
