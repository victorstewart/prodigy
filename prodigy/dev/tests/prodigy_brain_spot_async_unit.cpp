#include <networking/includes.h>
#include <prodigy/brain/brain.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/iaas/dev/dev.h>

class SpotTestBrain final : public Brain {
public:

  ~SpotTestBrain()
  {
    delete mesh;
    mesh = nullptr;
  }

  void armMachineNeuronControl(Machine *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  bool persistLocalRuntimeState(void) override { return true; }
};

class DeferredSpotIaaS final : public DevBrainIaaS {
public:

  CoroutineStack *pending = nullptr;
  bool completed = false;

  uint32_t checks = 0;

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>&) override
  {
    checks += 1;
    pending = coro;
    co_await coro->suspend();
    completed = true;
  }

  void complete(void)
  {
    pending->co_consume();
  }
};

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  Ring::createRing(8, 8, 32, 32, -1, -1, 0);
  int failed = 0;
  {
    SpotTestBrain brain = {};
    DeferredSpotIaaS iaas = {};
    brain.iaas = &iaas;

    // A certificate overdue for renewal: only a master may attempt it.
    PublicTlsCertificateState certificate = {};
    certificate.spec.applicationID = 1;
    certificate.spec.deploymentID = 1;  // 0 marks a transferred one no deployment has adopted
    certificate.spec.identityName = "api-public"_ctv;
    brain.masterAuthorityRuntimeState.publicTlsCertificates.push_back(certificate);
    const auto attempted = [&]() -> bool { return brain.masterAuthorityRuntimeState.publicTlsCertificates[0].failureCount > 0; };
    const auto fire = [&]() -> void { brain.dispatchTimeout(&brain.spotDecomissionChecker); };

    // The timer of a former master fires, does nothing and is not re-armed.
    brain.weAreMaster = false;
    brain.armSpotDecommissionChecker();
    failed += !brain.spotDecommissionCheckerArmed;
    fire();
    failed += !(iaas.checks == 0 && attempted() == false && brain.spotDecommissionCheckerArmed == false);

    // Mastership lost while the provider answers: no lifecycle work, no timer.
    brain.weAreMaster = true;
    brain.checkForSpotTerminations();
    brain.weAreMaster = false;
    iaas.complete();
    failed += !(iaas.checks == 1 && attempted() == false && brain.spotDecommissionCheckerArmed == false &&
                brain.spotDecommissionCheckActive == false);
    iaas.completed = false;

    // Re-elected while a check is still suspended: the new term's timer may
    // fire first, and the finishing check still leaves exactly one armed.
    brain.weAreMaster = true;
    brain.armSpotDecommissionChecker();
    brain.checkForSpotTerminations();
    fire();
    failed += !(iaas.checks == 2 && brain.spotDecommissionCheckerArmed == false);
    iaas.complete();
    failed += !(attempted() && brain.spotDecommissionCheckerArmed);
    iaas.completed = false;

    brain.checkForSpotTerminations();
    failed += !(brain.spotDecommissionCheckActive &&
                brain.spotDecommissionCheckCoroutine.hasSuspendedCoroutines() &&
                iaas.pending == &brain.spotDecommissionCheckCoroutine);
    iaas.complete();
    failed += !(iaas.completed && brain.spotDecommissionCheckActive == false &&
                brain.spotDecommissionCheckCoroutine.hasSuspendedCoroutines() == false);
    if (failed) std::fprintf(stderr, "spot async failed=%d\n", failed);
    Ring::shutdownForExec();
  }
  return failed == 0 ? 0 : 1;
}
