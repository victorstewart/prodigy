#pragma once

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <unistd.h>

#include <networking/includes.h>
#include <services/time.h>
#include <types/types.containers.h>
#include <databases/embedded/tidesdb.h>
#include <prodigy/mothership/mothership.tidesdb.inline.store.h>
#include <prodigy/runtime.environment.h>
#include <prodigy/command.capture.h>
#include <prodigy/mothership/mothership.provider.credential.types.h>

class MothershipProviderCredentialRegistry {
private:

  // Credentials (for example service-account JSON) exceed the value-log
  // threshold, so this store keeps values inline as well.
  MothershipInlineTidesDB db;

  constexpr static auto credentialsColumnFamily = "provider_credentials"_ctv;

  static void resolveDefaultDBPath(String& path)
  {
    if (const char *overridePath = getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); overridePath && overridePath[0] != '\0')
    {
      path.snprintf<"{}/provider_credentials"_ctv>(String(overridePath));
      return;
    }

    if (const char *home = getenv("HOME"); home && home[0] != '\0')
    {
      path.snprintf<"{}/.prodigy/mothership/provider_credentials"_ctv>(String(home));
      return;
    }

    path.assign("/tmp/prodigy-mothership/provider_credentials"_ctv);
  }

  static bool deserializeCredentialValue(const uint8_t *value, size_t valueSize, MothershipProviderCredential& credential)
  {
    String serialized;
    serialized.append(value, valueSize);
    return BitseryEngine::deserializeSafe(serialized, credential);
  }

  static bool stringHasContent(const String& value)
  {
    return value.size() > 0 && value[0] != '\0';
  }

  static void appendShellSingleQuoted(String& command, const String& value)
  {
    command.append('\'');
    for (uint64_t index = 0; index < value.size(); ++index)
    {
      if (value[index] == '\'')
      {
        command.append("'\\''"_ctv);
      }
      else
      {
        command.append(value[index]);
      }
    }
    command.append('\'');
  }

  static bool resolveGcpBootstrapAccessToken(const MothershipProviderCredential& credential,
                                             String& material,
                                             String *failure,
                                             ProdigyCommandCapture::Clock::time_point deadline)
  {
    material.clear();
    if (failure)
    {
      failure->clear();
    }

    String command = {};
    if (buildGcpBootstrapAccessTokenRefreshCommand(credential, command, failure) == false)
    {
      return false;
    }

    if (command.size() == 0)
    {
      material = credential.material;
      return true;
    }

    (void)deadline;
    // Executable credentials are resolved by the provider on its Ring.
    return true;
  }

  static bool resolveExecutablePath(const char *program, String& resolved)
  {
    resolved.clear();
    if (program == nullptr || program[0] == '\0')
    {
      return false;
    }

    const char *path = getenv("PATH");
    if (path == nullptr || path[0] == '\0')
    {
      return false;
    }

    const char *segment = path;
    while (true)
    {
      const char *separator = std::strchr(segment, ':');
      size_t segmentLength = separator ? size_t(separator - segment) : std::strlen(segment);

      resolved.clear();
      if (segmentLength == 0)
      {
        resolved.assign("./"_ctv);
        resolved.append(String(program));
      }
      else
      {
        resolved.append(reinterpret_cast<const uint8_t *>(segment), segmentLength);
        if (resolved.size() == 0 || resolved[resolved.size() - 1] != '/')
        {
          resolved.append("/"_ctv);
        }
        resolved.append(String(program));
      }

      if (::access(resolved.c_str(), X_OK) == 0)
      {
        return true;
      }

      if (separator == nullptr)
      {
        break;
      }

      segment = separator + 1;
    }

    resolved.clear();
    return false;
  }

  static bool buildAzureBootstrapAccessTokenRefreshCommand(const MothershipProviderCredential& credential, String& command, String *failure = nullptr)
  {
    command.clear();
    if (failure)
    {
      failure->clear();
    }

    if (credential.mode == MothershipProviderCredentialMode::staticMaterial)
    {
      return true;
    }

    if (credential.mode == MothershipProviderCredentialMode::azureCli)
    {
      String azPath = {};
      if (resolveExecutablePath("az", azPath))
      {
        appendShellSingleQuoted(command, azPath);
        command.append(" account get-access-token --resource-type arm --query accessToken -o tsv"_ctv);
      }
      else if (const char *home = getenv("HOME"); home && home[0] != '\0')
      {
        azPath.snprintf<"{}/.local/azure-cli-venv/bin/az"_ctv>(String(home));
        if (::access(azPath.c_str(), X_OK) == 0)
        {
          appendShellSingleQuoted(command, azPath);
          command.append(" account get-access-token --resource-type arm --query accessToken -o tsv"_ctv);
        }
        else
        {
          command.assign("az account get-access-token --resource-type arm --query accessToken -o tsv"_ctv);
        }
      }
      else
      {
        command.assign("az account get-access-token --resource-type arm --query accessToken -o tsv"_ctv);
      }
      return true;
    }

    if (failure)
    {
      failure->assign("provider credential mode invalid");
    }
    return false;
  }

  static bool buildAwsBootstrapCredentialRefreshCommand(const MothershipProviderCredential& credential, String& command, String *failure = nullptr)
  {
    command.clear();
    if (failure)
    {
      failure->clear();
    }

    if (credential.mode == MothershipProviderCredentialMode::staticMaterial)
    {
      return true;
    }

    if (credential.mode == MothershipProviderCredentialMode::awsCli)
    {
      command.assign("aws configure export-credentials"_ctv);
      if (auto it = credential.metadata.find("profile"_ctv); it != credential.metadata.end() && stringHasContent(it->second))
      {
        command.append(" --profile "_ctv);
        appendShellSingleQuoted(command, it->second);
      }
      command.append(" --format process"_ctv);
      return true;
    }

    if (credential.mode == MothershipProviderCredentialMode::awsImds)
    {
      return true;
    }

    if (failure)
    {
      failure->assign("provider credential mode invalid");
    }
    return false;
  }

  static bool resolveAzureBootstrapAccessToken(const MothershipProviderCredential& credential,
                                               String& material,
                                               String *failure,
                                               ProdigyCommandCapture::Clock::time_point deadline)
  {
    material.clear();
    if (failure)
    {
      failure->clear();
    }

    String command = {};
    if (buildAzureBootstrapAccessTokenRefreshCommand(credential, command, failure) == false)
    {
      return false;
    }

    if (command.size() == 0)
    {
      material = credential.material;
      return true;
    }

    (void)deadline;
    // Executable credentials are resolved by the provider on its Ring.
    return true;
  }

  static bool resolveAwsBootstrapCredentialMaterial(const MothershipProviderCredential& credential,
                                                     String& material,
                                                     String *failure,
                                                     ProdigyCommandCapture::Clock::time_point deadline)
  {
    material.clear();
    if (failure)
    {
      failure->clear();
    }

    String command = {};
    if (buildAwsBootstrapCredentialRefreshCommand(credential, command, failure) == false)
    {
      return false;
    }

    if (command.size() == 0)
    {
      material = credential.material;
      return true;
    }

    (void)deadline;
    // Executable credentials are resolved by the provider on its Ring.
    return true;
  }

  static bool buildGcpBootstrapAccessTokenRefreshCommand(const MothershipProviderCredential& credential, String& command, String *failure = nullptr)
  {
    command.clear();
    if (failure)
    {
      failure->clear();
    }

    switch (credential.mode)
    {
      case MothershipProviderCredentialMode::staticMaterial:
        {
          return true;
        }
      case MothershipProviderCredentialMode::gcloud:
        {
          command.assign("gcloud auth print-access-token"_ctv);
          return true;
        }
      case MothershipProviderCredentialMode::gcloudImpersonation:
        {
          command.assign("gcloud auth print-access-token --impersonate-service-account="_ctv);
          appendShellSingleQuoted(command, credential.impersonateServiceAccount);
          return true;
        }
      case MothershipProviderCredentialMode::externalAccountFile:
        {
          command.assign("GOOGLE_APPLICATION_CREDENTIALS="_ctv);
          appendShellSingleQuoted(command, credential.credentialPath);
          command.append(" gcloud auth application-default print-access-token"_ctv);
          return true;
        }
      case MothershipProviderCredentialMode::azureCli:
        {
          if (failure)
          {
            failure->assign("azureCli provider credential mode is invalid for GCP refresh");
          }
          return false;
        }
      case MothershipProviderCredentialMode::awsCli:
        {
          if (failure)
          {
            failure->assign("awsCli provider credential mode is invalid for GCP refresh");
          }
          return false;
        }
      case MothershipProviderCredentialMode::awsImds:
        {
          if (failure)
          {
            failure->assign("awsImds provider credential mode is invalid for GCP refresh");
          }
          return false;
        }
    }

    if (failure)
    {
      failure->assign("provider credential mode invalid");
    }
    return false;
  }

  static void describeGcpBootstrapAccessTokenRefreshHint(const MothershipProviderCredential& credential, String& hint)
  {
    hint.clear();
    switch (credential.mode)
    {
      case MothershipProviderCredentialMode::gcloud:
        {
          hint.assign("run `gcloud auth login` or refresh the active local gcloud session"_ctv);
          return;
        }
      case MothershipProviderCredentialMode::gcloudImpersonation:
        {
          hint.assign("refresh the local gcloud session or restore impersonation access for the configured service account"_ctv);
          return;
        }
      case MothershipProviderCredentialMode::externalAccountFile:
        {
          hint.assign("refresh the configured external-account credential or local ADC session"_ctv);
          return;
        }
      case MothershipProviderCredentialMode::staticMaterial:
        {
          return;
        }
      case MothershipProviderCredentialMode::azureCli:
        {
          return;
        }
      case MothershipProviderCredentialMode::awsCli:
        {
          return;
        }
      case MothershipProviderCredentialMode::awsImds:
        {
          return;
        }
    }
  }

  static void describeAzureBootstrapAccessTokenRefreshHint(const MothershipProviderCredential& credential, String& hint)
  {
    hint.clear();
    switch (credential.mode)
    {
      case MothershipProviderCredentialMode::azureCli:
        {
          hint.assign("run `az login` or refresh the active local Azure CLI session"_ctv);
          return;
        }
      case MothershipProviderCredentialMode::staticMaterial:
      case MothershipProviderCredentialMode::gcloud:
      case MothershipProviderCredentialMode::gcloudImpersonation:
      case MothershipProviderCredentialMode::externalAccountFile:
      case MothershipProviderCredentialMode::awsCli:
      case MothershipProviderCredentialMode::awsImds:
        {
          return;
        }
    }
  }

  static void describeAwsBootstrapCredentialRefreshHint(const MothershipProviderCredential& credential, String& hint)
  {
    hint.clear();
    switch (credential.mode)
    {
      case MothershipProviderCredentialMode::awsCli:
        {
          hint.assign("run `aws sso login` or refresh the active local AWS CLI session/profile"_ctv);
          return;
        }
      case MothershipProviderCredentialMode::staticMaterial:
      case MothershipProviderCredentialMode::gcloud:
      case MothershipProviderCredentialMode::gcloudImpersonation:
      case MothershipProviderCredentialMode::externalAccountFile:
      case MothershipProviderCredentialMode::azureCli:
      case MothershipProviderCredentialMode::awsImds:
        {
          return;
        }
    }
  }

  static bool normalizeCredentialForStorage(MothershipProviderCredential& credential, bool creating, String *failure)
  {
    if (stringHasContent(credential.name) == false)
    {
      if (failure)
      {
        failure->assign("provider credential name required");
      }
      return false;
    }

    if (credential.provider == MothershipClusterProvider::unknown)
    {
      if (failure)
      {
        failure->assign("provider credential provider required");
      }
      return false;
    }

    if ((credential.mode == MothershipProviderCredentialMode::gcloud || credential.mode == MothershipProviderCredentialMode::gcloudImpersonation || credential.mode == MothershipProviderCredentialMode::externalAccountFile) && credential.provider != MothershipClusterProvider::gcp)
    {
      if (failure)
      {
        failure->assign("non-static provider credential modes currently require provider=gcp");
      }
      return false;
    }

    if (credential.mode == MothershipProviderCredentialMode::azureCli && credential.provider != MothershipClusterProvider::azure)
    {
      if (failure)
      {
        failure->assign("azureCli provider credential mode requires provider=azure");
      }
      return false;
    }

    if (credential.mode == MothershipProviderCredentialMode::awsCli && credential.provider != MothershipClusterProvider::aws)
    {
      if (failure)
      {
        failure->assign("awsCli provider credential mode requires provider=aws");
      }
      return false;
    }

    if (credential.mode == MothershipProviderCredentialMode::awsImds && credential.provider != MothershipClusterProvider::aws)
    {
      if (failure)
      {
        failure->assign("awsImds provider credential mode requires provider=aws");
      }
      return false;
    }

    if (credential.mode == MothershipProviderCredentialMode::staticMaterial)
    {
      if (stringHasContent(credential.material) == false)
      {
        if (failure)
        {
          failure->assign("provider credential material required");
        }
        return false;
      }
    }
    else
    {
      credential.material.clear();
    }

    if (credential.mode == MothershipProviderCredentialMode::gcloudImpersonation && stringHasContent(credential.impersonateServiceAccount) == false)
    {
      if (failure)
      {
        failure->assign("provider credential impersonateServiceAccount required");
      }
      return false;
    }

    if (credential.mode != MothershipProviderCredentialMode::gcloudImpersonation)
    {
      credential.impersonateServiceAccount.clear();
    }

    if (credential.mode == MothershipProviderCredentialMode::externalAccountFile)
    {
      if (stringHasContent(credential.credentialPath) == false)
      {
        if (failure)
        {
          failure->assign("provider credential credentialPath required");
        }
        return false;
      }
      if (credential.credentialPath[0] != '/')
      {
        if (failure)
        {
          failure->assign("provider credential credentialPath must be absolute");
        }
        return false;
      }
    }
    else
    {
      credential.credentialPath.clear();
    }

    if (credential.allowPropagateToProdigy && credential.mode != MothershipProviderCredentialMode::staticMaterial)
    {
      if (failure)
      {
        failure->assign("only staticMaterial provider credentials may propagate to Prodigy");
      }
      return false;
    }

    int64_t now = Time::now<TimeResolution::ms>();
    if (creating && credential.createdAtMs == 0)
    {
      credential.createdAtMs = now;
    }

    credential.updatedAtMs = now;
    return true;
  }

public:

  explicit MothershipProviderCredentialRegistry(const String& path = ""_ctv)
      : db(path.size() > 0 ? path : []() -> String {
          String resolved;
          resolveDefaultDBPath(resolved);
          return resolved;
        }(),
           // A durable cluster record can name a credential as soon as its
           // write is answered, so the credential must be on disk by then too.
           TidesDB::Durability::full, registryColumnFamilies())
  {
  }

  static std::vector<std::string> registryColumnFamilies(void) { return {MothershipInlineTidesDBStore::text(credentialsColumnFamily)}; }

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

  static bool resolveCredentialMaterial(
      const MothershipProviderCredential& credential,
      String& material,
      String *failure = nullptr,
      ProdigyCommandCapture::Clock::time_point deadline = ProdigyCommandCapture::Clock::time_point::max())
  {
    material.clear();
    if (failure)
    {
      failure->clear();
    }

    switch (credential.mode)
    {
      case MothershipProviderCredentialMode::staticMaterial:
        {
          material = credential.material;
          if (stringHasContent(material) == false)
          {
            if (failure)
            {
              failure->assign("provider credential material required");
            }
            return false;
          }
          return true;
        }
      case MothershipProviderCredentialMode::gcloud:
      case MothershipProviderCredentialMode::gcloudImpersonation:
      case MothershipProviderCredentialMode::externalAccountFile:
        {
          if (credential.provider != MothershipClusterProvider::gcp)
          {
            if (failure)
            {
              failure->assign("non-static provider credential modes currently require provider=gcp");
            }
            return false;
          }
          return resolveGcpBootstrapAccessToken(credential, material, failure, deadline);
        }
      case MothershipProviderCredentialMode::azureCli:
        {
          if (credential.provider != MothershipClusterProvider::azure)
          {
            if (failure)
            {
              failure->assign("azureCli provider credential mode requires provider=azure");
            }
            return false;
          }
          return resolveAzureBootstrapAccessToken(credential, material, failure, deadline);
        }
      case MothershipProviderCredentialMode::awsCli:
        {
          if (credential.provider != MothershipClusterProvider::aws)
          {
            if (failure)
            {
              failure->assign("awsCli provider credential mode requires provider=aws");
            }
            return false;
          }
          return resolveAwsBootstrapCredentialMaterial(credential, material, failure, deadline);
        }
      case MothershipProviderCredentialMode::awsImds:
        {
          if (credential.provider != MothershipClusterProvider::aws)
          {
            if (failure)
            {
              failure->assign("awsImds provider credential mode requires provider=aws");
            }
            return false;
          }
          return true;
        }
    }

    if (failure)
    {
      failure->assign("provider credential mode invalid");
    }
    return false;
  }

  static bool applyCredentialToRuntimeEnvironment(
      const MothershipProviderCredential& credential,
      ProdigyRuntimeEnvironmentConfig& runtimeEnvironment,
      String *failure = nullptr,
      ProdigyCommandCapture::Clock::time_point deadline = ProdigyCommandCapture::Clock::time_point::max())
  {
    runtimeEnvironment.providerCredentialMaterial.clear();
    runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.clear();
    runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.clear();
    runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand.clear();
    runtimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint.clear();
    runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand.clear();
    runtimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint.clear();
    if (failure)
    {
      failure->clear();
    }

    if (resolveCredentialMaterial(credential, runtimeEnvironment.providerCredentialMaterial, failure, deadline) == false)
    {
      return false;
    }

    if (credential.provider == MothershipClusterProvider::gcp && credential.mode != MothershipProviderCredentialMode::staticMaterial)
    {
      if (buildGcpBootstrapAccessTokenRefreshCommand(credential, runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand, failure) == false)
      {
        runtimeEnvironment.providerCredentialMaterial.clear();
        runtimeEnvironment.gcp.bootstrapAccessTokenRefreshCommand.clear();
        return false;
      }

      describeGcpBootstrapAccessTokenRefreshHint(credential, runtimeEnvironment.gcp.bootstrapAccessTokenRefreshFailureHint);
    }
    else if (credential.provider == MothershipClusterProvider::azure && credential.mode == MothershipProviderCredentialMode::azureCli)
    {
      if (buildAzureBootstrapAccessTokenRefreshCommand(credential, runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand, failure) == false)
      {
        runtimeEnvironment.providerCredentialMaterial.clear();
        runtimeEnvironment.azure.bootstrapAccessTokenRefreshCommand.clear();
        return false;
      }

      describeAzureBootstrapAccessTokenRefreshHint(credential, runtimeEnvironment.azure.bootstrapAccessTokenRefreshFailureHint);
    }
    else if (credential.provider == MothershipClusterProvider::aws && credential.mode == MothershipProviderCredentialMode::awsCli)
    {
      if (buildAwsBootstrapCredentialRefreshCommand(credential, runtimeEnvironment.aws.bootstrapCredentialRefreshCommand, failure) == false)
      {
        runtimeEnvironment.providerCredentialMaterial.clear();
        runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.clear();
        return false;
      }

      describeAwsBootstrapCredentialRefreshHint(credential, runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint);
    }

    return true;
  }

  static bool prepareGcpRingRuntimeEnvironment(const MothershipProviderCredential& credential,
                                               const ProdigyRuntimeEnvironmentConfig& source,
                                               ProdigyRuntimeEnvironmentConfig& runtimeEnvironment,
                                               String *failure = nullptr,
                                               ProdigyCommandCapture::Clock::time_point deadline = ProdigyCommandCapture::Clock::time_point::max())
  {
    if (credential.provider != MothershipClusterProvider::gcp || source.kind != ProdigyEnvironmentKind::gcp)
    {
      if (failure)
      {
        failure->assign("GCP Ring runtime requires GCP credential and environment");
      }
      return false;
    }

    prodigyOwnRuntimeEnvironmentConfig(source, runtimeEnvironment);
    if (applyCredentialToRuntimeEnvironment(credential, runtimeEnvironment, failure, deadline) == false)
    {
      return false;
    }
    return true;
  }

  bool credentialExists(const String& name, bool& exists, String *failure = nullptr)
  {
    exists = false;

    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("provider credential name required");
      }
      return false;
    }

    String serialized;
    String readFailure;
    if (db.read(credentialsColumnFamily, name, serialized, &readFailure))
    {
      exists = true;
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (readFailure == "record not found"_ctv)
    {
      if (failure)
      {
        failure->clear();
      }
      return true;
    }

    if (failure)
    {
      *failure = readFailure;
    }
    return false;
  }

  // The record upsertCredential would store, computed without writing, plus
  // the record it would replace.  A caller that must validate before any
  // side effect uses it, then writes with commitCredentialUpsert and, if a
  // later step fails, undoes the write with restoreCredential.
  bool previewCredentialUpsert(const MothershipProviderCredential& credential, MothershipProviderCredential& stored,
                               bool& existed, MothershipProviderCredential& previous, String *failure = nullptr)
  {
    auto section = db.section();
    return mergeCredentialForUpsert(credential, stored, existed, previous, failure);
  }

  static bool sameStoredCredential(const MothershipProviderCredential& left, const MothershipProviderCredential& right)
  {
    MothershipProviderCredential leftCopy = left;
    MothershipProviderCredential rightCopy = right;
    String leftSerialized;
    String rightSerialized;
    BitseryEngine::serialize(leftSerialized, leftCopy);
    BitseryEngine::serialize(rightSerialized, rightCopy);
    return leftSerialized.equals(rightSerialized);
  }

  // Writes credential as upsertCredential does, in one store section with
  // reading the record it replaces, and only if that record is still the
  // one previewCredentialUpsert answered (previewedExisted,
  // previewedPrevious): a record another command wrote meanwhile is never
  // overwritten unseen.  written is the exact record stored, which
  // restoreCredential needs.
  bool commitCredentialUpsert(const MothershipProviderCredential& credential, bool previewedExisted,
                              const MothershipProviderCredential& previewedPrevious,
                              MothershipProviderCredential& written, String *failure = nullptr)
  {
    auto section = db.section();
    MothershipProviderCredential stored = {};
    MothershipProviderCredential previous = {};
    bool existed = false;
    if (mergeCredentialForUpsert(credential, stored, existed, previous, failure) == false)
    {
      return false;
    }
    if (existed != previewedExisted || (existed && sameStoredCredential(previous, previewedPrevious) == false))
    {
      if (failure) failure->snprintf<"provider credential {} changed while the command ran"_ctv>(stored.name);
      return false;
    }
    String serialized;
    BitseryEngine::serialize(serialized, stored);
    if (db.write(credentialsColumnFamily, stored.name, serialized, failure) == false)
    {
      return false;
    }
    written = stored;
    return true;
  }

  // Undoes commitCredentialUpsert: puts previous back, or removes the record
  // if none existed, only while the stored record is still exactly written.
  // A record another command wrote or removed since is left as it is, and
  // the call fails saying so.
  bool restoreCredential(const String& name, bool existed, const MothershipProviderCredential& previous,
                         const MothershipProviderCredential& written, String *failure = nullptr)
  {
    auto section = db.section();
    bool exists = false;
    if (credentialExists(name, exists, failure) == false)
    {
      return false;
    }
    MothershipProviderCredential current = {};
    if (exists && getCredential(name, current, failure) == false)
    {
      return false;
    }
    if (exists == false || sameStoredCredential(current, written) == false)
    {
      if (failure) failure->snprintf<"provider credential {} changed since this command wrote it; left as it is"_ctv>(name);
      return false;
    }
    if (existed == false)
    {
      return removeCredential(name, failure);
    }
    String serialized;
    BitseryEngine::serialize(serialized, previous);
    return db.write(credentialsColumnFamily, previous.name, serialized, failure);
  }

  // Puts back a record copied out of this registry, unchanged.
  bool restoreCredentialRecord(const MothershipProviderCredential& credential, String *failure = nullptr)
  {
    if (credential.name.size() == 0)
    {
      if (failure) failure->assign("provider credential name required"_ctv);
      return false;
    }
    MothershipProviderCredential stored = credential;
    String serialized;
    BitseryEngine::serialize(serialized, stored);
    return db.write(credentialsColumnFamily, stored.name, serialized, failure);
  }

  bool upsertCredential(const MothershipProviderCredential& credential, MothershipProviderCredential *storedCredential = nullptr, String *failure = nullptr)
  {
    auto section = db.section();
    MothershipProviderCredential stored = {};
    MothershipProviderCredential previous = {};
    bool exists = false;
    if (mergeCredentialForUpsert(credential, stored, exists, previous, failure) == false)
    {
      return false;
    }

    String serialized;
    BitseryEngine::serialize(serialized, stored);
    if (db.write(credentialsColumnFamily, stored.name, serialized, failure) == false)
    {
      return false;
    }

    if (storedCredential != nullptr)
    {
      *storedCredential = stored;
    }

    return true;
  }

  bool mergeCredentialForUpsert(const MothershipProviderCredential& credential, MothershipProviderCredential& stored,
                                bool& exists, MothershipProviderCredential& existing, String *failure)
  {
    stored = credential;
    exists = false;
    existing = {};
    if (credentialExists(stored.name, exists, failure) == false)
    {
      return false;
    }

    if (exists)
    {
      if (getCredential(stored.name, existing, failure) == false)
      {
        return false;
      }

      stored.createdAtMs = existing.createdAtMs;
      if (stored.mode == MothershipProviderCredentialMode::staticMaterial && stored.material.size() == 0)
      {
        stored.material = existing.material;
      }
      if (stored.allowPropagateOmitted && existing.allowPropagateToProdigy)
      {
        stored.allowPropagateToProdigy = true;
      }
      for (const auto& [key, value] : existing.metadata)
      {
        if (stored.metadata.find(key) == stored.metadata.end())
        {
          stored.metadata.insert_or_assign(key, value);
        }
      }
    }

    return normalizeCredentialForStorage(stored, !exists, failure);
  }

  bool createCredential(const MothershipProviderCredential& credential, MothershipProviderCredential *storedCredential = nullptr, String *failure = nullptr)
  {
    auto section = db.section();
    bool exists = false;
    if (credentialExists(credential.name, exists, failure) == false)
    {
      return false;
    }

    if (exists)
    {
      if (failure)
      {
        failure->assign("provider credential already exists");
      }
      return false;
    }

    String serialized;
    MothershipProviderCredential stored = credential;
    if (normalizeCredentialForStorage(stored, true, failure) == false)
    {
      return false;
    }

    BitseryEngine::serialize(serialized, stored);
    if (db.write(credentialsColumnFamily, stored.name, serialized, failure) == false)
    {
      return false;
    }

    if (storedCredential != nullptr)
    {
      *storedCredential = stored;
    }

    return true;
  }

  bool getCredential(const String& name, MothershipProviderCredential& credential, String *failure = nullptr)
  {
    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("provider credential name required");
      }
      return false;
    }

    String serialized;
    if (db.read(credentialsColumnFamily, name, serialized, failure) == false)
    {
      return false;
    }

    if (deserializeCredentialValue(reinterpret_cast<const uint8_t *>(serialized.data()), serialized.size(), credential) == false)
    {
      if (failure)
      {
        failure->assign("provider credential decode failed");
      }
      return false;
    }

    return true;
  }

  bool removeCredential(const String& name, String *failure = nullptr)
  {
    if (name.size() == 0)
    {
      if (failure)
      {
        failure->assign("provider credential name required");
      }
      return false;
    }

    return db.remove(credentialsColumnFamily, name, failure);
  }

  bool listCredentials(Vector<MothershipProviderCredential>& credentials, String *failure = nullptr)
  {
    credentials.clear();

    Vector<String> serializedCredentials;
    if (db.listValues(credentialsColumnFamily, serializedCredentials, failure) == false)
    {
      return false;
    }

    for (const String& serialized : serializedCredentials)
    {
      MothershipProviderCredential credential = {};
      if (deserializeCredentialValue(reinterpret_cast<const uint8_t *>(serialized.data()), serialized.size(), credential) == false)
      {
        if (failure)
        {
          failure->assign("provider credential decode failed");
        }
        return false;
      }

      credentials.push_back(credential);
    }

    return true;
  }
};
