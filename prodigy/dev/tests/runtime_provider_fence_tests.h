#pragma once

// The provider wrapper of a Brain while a machine retirement or an elastic
// address saga holds a fence. The unit that includes this defines
// PRODIGY_RUNTIME_PERSISTENCE_UNIT before runtime.h.

#include <prodigy/iaas/runtime/runtime.h>

struct RuntimeProviderFenceFixture {
  // Answers no request. It only records whose key each one carried.
  String authorization;
  ProdigyPersistentBootState persisted;
  uint32_t persistedCount = 0;
  std::unique_ptr<RuntimeAwareBrainIaaS> iaas;

  static MultiCurlClient::Ticket submit(void *context, MultiCurlClient::Request&& request, MultiCurlClient::Callback)
  {
    auto& fixture = *static_cast<RuntimeProviderFenceFixture *>(context);
    for (const auto& header : request.headers)
      if (header.name.equals("Authorization"_ctv)) fixture.authorization.assign(header.value);
    return {};
  }

  static bool cancel(void *, MultiCurlClient::Ticket) { return true; }
  static void queueDelay(void *, TimeoutPacket *) {}
  static void cancelDelay(void *, TimeoutPacket *) {}

  static ProdigyRuntimeEnvironmentConfig environment(const String& scope, const String& key)
  {
    ProdigyRuntimeEnvironmentConfig config = {};
    config.kind = ProdigyEnvironmentKind::vultr;
    config.providerScope.assign(scope);
    config.providerCredentialMaterial.assign(key);
    return config;
  }

  RuntimeProviderFenceFixture()
  {
    ProdigyPersistentBootState boot = {};
    prodigyOwnRuntimeEnvironmentConfig(environment("ewr"_ctv, "old-key"_ctv), boot.runtimeEnvironment);
    ProdigyProviderServices services = {};
    services.http = {this, submit, cancel};
    services.delay = {this, queueDelay, cancelDelay};
    iaas = std::make_unique<RuntimeAwareBrainIaaS>(nullptr, boot.bootstrapConfig, boot, services, 0x1234);
    iaas->setAsyncBootStatePersistence([this](ProdigyPersistentBootState state, uint64_t, std::function<void(bool)> done) {
      persisted = std::move(state);
      ++persistedCount;
      done(true);
      return true;
    });
  }

  bool ready(void) const
  {
    const auto binding = iaas->machineInventoryBinding();
    return binding.cloud && binding.generation;
  }

  bool usesKey(const char *key)
  {
    CoroutineStack stack;
    String failure, expected;
    authorization.reset();
    iaas->destroyMachine(&stack, "retired-machine"_ctv, failure);
    expected.assign("Bearer "_ctv);
    expected.append(key);
    return stack.hasSuspendedCoroutines() == false && failure.empty() == false && authorization.equals(expected);
  }

  bool applied(const char *scope, const char *key)
  {
    const auto& environment = persisted.runtimeEnvironment;
    return ready() && iaas->providerReconfigurationPendingForTest() == false && usesKey(key) &&
           environment.providerScope.equals(String(scope)) && environment.providerCredentialMaterial.equals(String(key));
  }
};

static void testRuntimeProviderFences(TestSuite& suite)
{
  using Fixture = RuntimeProviderFenceFixture;
  {
    Fixture f;
    const auto before = f.iaas->machineInventoryBinding();
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "old-key"_ctv));
    suite.expect(f.applied("ewr", "old-key") && f.iaas->machineInventoryBinding() == before,
                 "provider_fence_election_during_a_retirement_keeps_the_provider_usable");
    f.iaas->setProviderReconfigurationFenceActive(false);
    suite.expect(f.applied("ewr", "old-key"), "provider_fence_retirement_end_keeps_the_provider_usable");
  }
  {
    Fixture f;
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "new-key"_ctv));
    suite.expect(f.applied("ewr", "new-key"), "provider_fence_rotated_credential_reaches_the_retirement");
  }
  {
    // An operation in flight keeps its provider. The rotated credential then
    // waits for that operation alone.
    Fixture f;
    bool destroyed = false, entered = false, resumed = false;
    f.iaas->installProviderDelegateForTest(std::make_unique<SuspendedRuntimeBrainIaaS>(destroyed, entered, resumed));
    CoroutineStack stack;
    bytell_hash_set<Machine *> machines;
    String error;
    f.iaas->spinMachines(&stack, MachineLifetime::ondemand, {}, 1, machines, error);
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "new-key"_ctv));
    const bool waited = entered && !destroyed && !f.ready() && f.iaas->providerReconfigurationPendingForTest();
    stack.co_consume();
    suite.expect(waited && resumed && destroyed && f.applied("ewr", "new-key"),
                 "provider_fence_rotated_credential_waits_only_for_the_operation_in_flight");
  }
  {
    // A purchase in flight stays bound to its provider when the same
    // environment is sent again, also after a change that is taken back.
    Fixture f;
    bool destroyed = false, entered = false, resumed = false;
    f.iaas->installProviderDelegateForTest(std::make_unique<SuspendedRuntimeBrainIaaS>(destroyed, entered, resumed));
    const auto bound = f.iaas->machineInventoryBinding();
    CoroutineStack stack;
    bytell_hash_set<Machine *> machines;
    String error;
    f.iaas->spinMachines(&stack, MachineLifetime::ondemand, {}, 1, machines, error);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "old-key"_ctv));
    const bool kept = entered && f.ready() && f.iaas->machineInventoryBinding() == bound;
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "new-key"_ctv));
    const bool waited = !f.ready();
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "old-key"_ctv));
    stack.co_consume();
    suite.expect(kept && waited && resumed && !destroyed && f.iaas->machineInventoryBinding() == bound,
                 "provider_fence_unchanged_configuration_keeps_a_purchase_bound");
  }
  {
    // A credential rotated during a purchase. The purchase keeps its binding
    // only where the scope proves that the account is the same one.
    struct Case { ProdigyEnvironmentKind kind; const char *scope, *requestedScope; bool same; const char *name; };
    const Case cases[] = {
        {ProdigyEnvironmentKind::vultr, "ewr", "ewr", false, "provider_fence_rotation_of_an_unnamed_vultr_account_unbinds"},
        {ProdigyEnvironmentKind::aws, "us-east-1", "us-east-1", false, "provider_fence_rotation_of_an_unnamed_aws_account_unbinds"},
        {ProdigyEnvironmentKind::aws, "acct-1234567/us-east-1", "acct-1234567/us-east-1", false, "provider_fence_rotation_of_an_aws_alias_unbinds"},
        {ProdigyEnvironmentKind::aws, "123456789012/us-east-1", "123456789012/us-east-1", true, "provider_fence_rotation_in_a_named_aws_account_keeps_the_purchase"},
        {ProdigyEnvironmentKind::aws, "123456789012/us-east-1", "210987654321/us-east-1", false, "provider_fence_other_aws_account_unbinds"},
        {ProdigyEnvironmentKind::aws, "123456789012/us-east-1", "123456789012/us-west-2", false, "provider_fence_other_aws_region_unbinds"},
    };
    for (const Case& test : cases)
    {
      Fixture f;
      auto environment = Fixture::environment(String(test.scope), "old-key"_ctv);
      environment.kind = test.kind;
      f.iaas->configureRuntimeEnvironment(environment);
      bool destroyed = false, entered = false, resumed = false;
      f.iaas->installProviderDelegateForTest(std::make_unique<SuspendedRuntimeBrainIaaS>(destroyed, entered, resumed));
      const auto bound = f.iaas->machineInventoryBinding();
      CoroutineStack stack;
      bytell_hash_set<Machine *> machines;
      String error;
      f.iaas->spinMachines(&stack, MachineLifetime::ondemand, {}, 1, machines, error);
      environment.providerScope.assign(String(test.requestedScope));
      environment.providerCredentialMaterial.assign("new-key"_ctv);
      f.iaas->configureRuntimeEnvironment(environment);
      const auto during = f.iaas->machineInventoryBinding();
      stack.co_consume();
      const auto after = f.iaas->machineInventoryBinding();
      suite.expect(entered && resumed && destroyed && bound.cloud && !during.cloud && after.cloud &&
                       (during == bound) == test.same && (after == bound) == test.same,
                   test.name);
    }
  }
  {
    Fixture f;
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("lax"_ctv, "other-key"_ctv));
    const bool held = !f.ready() && f.persistedCount == 0 && f.usesKey("old-key");
    CoroutineStack stack;
    ProviderElasticAddressPlan plan;
    String error;
    f.iaas->prepareProviderElasticAddress(&stack, {}, 1, plan, error);
    suite.expect(held && !stack.hasSuspendedCoroutines() &&
                     error.equals("a provider configuration change is pending; retry the elastic address when it is applied"_ctv),
                 "provider_fence_other_scope_buys_nothing_until_the_retirement_ends");
    f.iaas->configureRuntimeEnvironment(Fixture::environment("sea"_ctv, "third-key"_ctv));
    f.iaas->setProviderReconfigurationFenceActive(true);
    suite.expect(!f.ready() && f.persistedCount == 0 && f.usesKey("old-key"), "provider_fence_second_configuration_waits_too");
    f.iaas->setProviderReconfigurationFenceActive(false);
    suite.expect(f.persistedCount == 1 && f.applied("sea", "third-key"), "provider_fence_newest_configuration_is_applied_once");
  }
  {
    Fixture f;
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("lax"_ctv, "other-key"_ctv));
    f.iaas->configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "new-key"_ctv));
    const bool rotated = f.applied("ewr", "new-key");
    f.iaas->setProviderReconfigurationFenceActive(false);
    suite.expect(rotated && f.applied("ewr", "new-key"), "provider_fence_return_to_the_current_scope_drops_the_change");
  }
  for (const bool elasticFirst : {false, true})
  {
    Fixture f;
    suite.expect(f.iaas->setElasticAddressReleaseFenceActive(true), "provider_fence_elastic_accepts_a_provider");
    f.iaas->setProviderReconfigurationFenceActive(true);
    f.iaas->configureRuntimeEnvironment(Fixture::environment("lax"_ctv, "other-key"_ctv));
    if (elasticFirst) f.iaas->setElasticAddressReleaseFenceActive(false);
    else f.iaas->setProviderReconfigurationFenceActive(false);
    const bool held = !f.ready() && f.persistedCount == 0 && f.usesKey("old-key");
    if (elasticFirst) f.iaas->setProviderReconfigurationFenceActive(false);
    else f.iaas->setElasticAddressReleaseFenceActive(false);
    suite.expect(held && f.applied("lax", "other-key"), "provider_fence_waits_for_the_last_fence");
  }
  {
    // A wrapper that still has no provider has no account to protect.
    ProdigyPersistentBootState boot = {};
    RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {}, 0x1234);
    iaas.setProviderReconfigurationFenceActive(true);
    iaas.configureRuntimeEnvironment(Fixture::environment("ewr"_ctv, "old-key"_ctv));
    suite.expect(iaas.machineInventoryBinding().cloud && !iaas.providerReconfigurationPendingForTest(),
                 "provider_fence_first_configuration_is_applied_at_once");
  }
}
