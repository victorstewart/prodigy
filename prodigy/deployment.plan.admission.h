#pragma once

// The plan-only part of Brain's spinApplication admission.  Every
// application takes exactly these generic checks: its
// deployment plan is the source of truth for its own shape.  Cluster-state
// checks (reservation, deployment ID ownership, retained recovery) follow in
// Brain.

#include <prodigy/types.h>
#include <prodigy/application.container.privileges.h>

static inline bool prodigyValidateTaskDeploymentPlan(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (plan.config.type != ApplicationType::task)
  {
    return true;
  }

  if (plan.config.taskExecutionPolicy != TaskExecutionPolicy::runOnce && plan.config.taskExecutionPolicy != TaskExecutionPolicy::untilSucceeded)
  {
    failure.assign("invalid plan: taskExecutionPolicy must be runOnce or untilSucceeded"_ctv);
    return false;
  }
  if (plan.isStateful)
  {
    failure.assign("invalid plan: task deployments cannot be stateful"_ctv);
    return false;
  }
  if (plan.stateless.nBase != 1)
  {
    failure.assign("invalid plan: task deployments require the normalized implicit single attempt"_ctv);
    return false;
  }
  if (plan.canaryCount > 0 || plan.canariesMustLiveForMinutes > 0)
  {
    failure.assign("invalid plan: task deployments cannot configure canaries"_ctv);
    return false;
  }
  if (plan.horizontalScalers.empty() == false || plan.verticalScalers.empty() == false)
  {
    failure.assign("invalid plan: task deployments cannot configure scalers"_ctv);
    return false;
  }
  if (plan.wormholes.empty() == false || plan.publicTLS.empty() == false || plan.advertisements.empty() == false)
  {
    failure.assign("invalid plan: task deployments cannot publish inbound services"_ctv);
    return false;
  }

  return true;
}

static inline bool prodigyValidateApplicationContainerPrivileges(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (prodigyApplicationContainerPrivilegesAllowed(plan.useHostNetworkNamespace, plan.config))
  {
    return true;
  }
  failure.assign("invalid plan: host network namespace or requested capability is not approved for applications"_ctv);
  return false;
}

// A plan advertises only its own application's roles. A subscriber of
// another application's role would otherwise be paired with this plan's
// containers, so Mothership and Brain both refuse such a plan.
static inline bool prodigyValidatePlanAdvertisesOwnApplication(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  for (const Advertisement& advertisement : plan.advertisements)
  {
    if (uint16_t(advertisement.service >> 48) != plan.config.applicationID)
    {
      failure.assign("invalid plan: an advertisement must name a role of the plan's own application"_ctv);
      return false;
    }
  }
  return true;
}

// Fields a submitted plan cannot run without: zero memory schedules nothing
// sensible, zero msTilHealthy fails every launch at once, zero sTilKillable
// kills a stateful member mid-write and zero nBase deploys nothing. Checked at
// submission only, so a plan already stored by a running cluster still loads.
static inline bool prodigyValidateDeploymentPlanRequiredFields(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  const bool isTask = plan.config.type == ApplicationType::task;
  if (plan.config.memoryMB == 0)
  {
    failure.assign("invalid plan: config.memoryMB is required"_ctv);
  }
  else if (isTask == false && plan.config.msTilHealthy == 0)
  {
    failure.assign("invalid plan: config.msTilHealthy is required"_ctv);
  }
  else if (plan.isStateful && plan.config.sTilKillable == 0)
  {
    failure.assign("invalid plan: config.sTilKillable is required for a stateful application"_ctv);
  }
  else if (isTask == false && plan.isStateful == false && plan.stateless.nBase == 0)
  {
    failure.assign("invalid plan: stateless.nBase is required"_ctv);
  }
  return failure.empty();
}

// Panels are served by the application's running containers, which a task has
// only until it ends.
static inline bool prodigyValidateDeploymentPlanPanels(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (plan.panels.empty()) return true;
  if (plan.config.type == ApplicationType::task) failure.assign("invalid plan: a task cannot have panels"_ctv);
  else if (plan.panels.size() > DeploymentPanel::maximumPanels)
    failure.snprintf<"invalid plan: at most {itoa} panels"_ctv>(uint64_t(DeploymentPanel::maximumPanels));
  for (uint32_t index = 0; index < plan.panels.size() && failure.empty(); ++index)
  {
    const DeploymentPanel& panel = plan.panels[index];
    if (!panel.valid())
      failure.assign("invalid plan: a panel needs a title of 1 to 32 bytes and an absolute path of letters, digits, '-', '_', '.' and '/'"_ctv);
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (plan.panels[earlier].path.equals(panel.path)) failure.assign("invalid plan: two panels have the same path"_ctv);
  }
  return failure.empty();
}

// A public certificate is known by its application and identity name, so each
// wormhole of a plan needs a name of its own.
static inline bool prodigyValidateDeploymentPlanPublicTLSNames(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  for (uint32_t index = 0; index < plan.publicTLS.size(); ++index)
  {
    for (uint32_t earlier = 0; earlier < index; ++earlier)
    {
      if (plan.publicTLS[earlier].identityName.equals(plan.publicTLS[index].identityName))
      {
        failure.snprintf<"publicTLS.identityName {} is used by wormholes {} and {}; each needs its own"_ctv>(
            plan.publicTLS[index].identityName, plan.publicTLS[earlier].wormholeName, plan.publicTLS[index].wormholeName);
        return false;
      }
    }
  }
  return true;
}

// Growth maximums bound autoscaling only, so one below what the plan itself
// starts with contradicts the plan. A successor of a store that has already
// grown past its maximum is admitted: it keeps its size and grows no further.
static inline bool prodigyValidateDeploymentPlanMaximums(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  auto onDownscale = [](const Scaler& scaler) {
    return scaler.maxValue != 0 && scaler.direction != Scaler::Direction::upscale;
  };
  if (std::any_of(plan.horizontalScalers.begin(), plan.horizontalScalers.end(), onDownscale) ||
      std::any_of(plan.verticalScalers.begin(), plan.verticalScalers.end(), onDownscale))
  {
    failure.assign("invalid plan: maxValue belongs on an upscale rule"_ctv);
    return false;
  }
  if (const uint32_t maximum = plan.horizontalMaximum(); maximum != 0 && !plan.isStateful && maximum < plan.stateless.nBase)
  {
    failure.snprintf<"invalid plan: horizontalScalers.maxValue {itoa} is below stateless.nBase {itoa}"_ctv>(
        uint64_t(maximum), uint64_t(plan.stateless.nBase));
    return false;
  }
  struct Resource {
    ScalingDimension dimension;
    const char *field;
  };
  for (const Resource& resource : {Resource {ScalingDimension::cpu, "nLogicalCores"},
                                   Resource {ScalingDimension::memory, "memoryMB"},
                                   Resource {ScalingDimension::storage, "storageMB"}})
  {
    const uint32_t maximum = plan.verticalMaximum(resource.dimension);
    const uint32_t start = plan.startingMemberResource(resource.dimension);
    if (maximum == 0 || maximum >= start) continue;
    failure.snprintf<"invalid plan: verticalScalers.maxValue {itoa} is below config.{} {itoa}"_ctv>(
        uint64_t(maximum), String(resource.field), uint64_t(start));
    return false;
  }
  if (plan.stateful.maxShardGroups != 0)
  {
    if (!plan.isStateful || plan.stateful.neverShard)
    {
      failure.assign("invalid plan: stateful.maxShardGroups needs a stateful application that may shard"_ctv);
      return false;
    }
    if (plan.stateful.maxShardGroups > maxStatefulShardGroups)
    {
      failure.snprintf<"invalid plan: stateful.maxShardGroups must be between 1 and {itoa}"_ctv>(uint64_t(maxStatefulShardGroups));
      return false;
    }
  }
  return true;
}

// The clusters themselves are Mothership's to check, against the fleet.
static inline bool prodigyValidateDeploymentPlanFleet(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (plan.fleet.absent()) return true;
  if (plan.fleet.valid() == false) failure.assign("invalid plan: the fleet section names no valid choice of clusters"_ctv);
  else if (plan.config.type == ApplicationType::task) failure.assign("invalid plan: a task runs in one cluster and cannot have a fleet section"_ctv);
  else if (plan.fleet.replicate && plan.isStateful == false) failure.assign("invalid plan: only a stateful application replicates between clusters"_ctv);
  return failure.empty();
}

static inline bool prodigyValidateDeploymentPlanAdmission(const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (prodigyValidateDeploymentPlanFleet(plan, failure) == false) return false;
  if (!plan.machineTypes.valid())
  {
    failure.assign("invalid plan: machineTypes requires up to 16 distinct nonempty names per list and preferences within any restricted set"_ctv);
    return false;
  }
  // Role prefixes are never authored: only the canonical derivation from the
  // application ID is admitted, and a stateless plan carries none.
  if (plan.isStateful ? !prodigyStatefulServicePrefixesDerived(plan.stateful, plan.config.applicationID)
                      : (plan.stateful.clientPrefix | plan.stateful.siblingPrefix | plan.stateful.cousinPrefix |
                         plan.stateful.seedingPrefix | plan.stateful.shardingPrefix) != 0)
  {
    failure.assign("invalid plan: stateful mesh role prefixes must be derived from config.applicationID"_ctv);
    return false;
  }
  // A container is told every pairing as (application, role, group), so a
  // declared service must sit on one of the five roles.  topologyBridge is
  // never declared: the runtime derives it.
  for (const Advertisement& advertisement : plan.advertisements)
  {
    if (prodigyPairingServiceRole(advertisement.service) == 0)
    {
      failure.assign("invalid plan: every advertisement must name a role: clients, siblings, cousins, seeding or sharding"_ctv);
      return false;
    }
  }
  if (prodigyValidatePlanAdvertisesOwnApplication(plan, failure) == false) return false;
  for (const Subscription& subscription : plan.subscriptions)
  {
    if (prodigyPairingServiceRole(subscription.service) == 0)
    {
      failure.assign("invalid plan: every subscription must name a role: clients, siblings, cousins, seeding or sharding"_ctv);
      return false;
    }
  }
  if (plan.isStateful && !StatefulMeshRoles::forShardGroup(plan.stateful, plan.config.applicationID, 0).hasDistinctServices())
  {
    failure.assign("invalid plan: stateful mesh roles must identify distinct services"_ctv);
    return false;
  }
  if (prodigyApplicationIsolatedChildCgroupsValid(plan.config) == false)
  {
    failure.assign("invalid plan: isolatedChildCgroups must be between 1 and maxIsolatedChildCgroups with isolatedChildMemoryMB, else 0"_ctv);
    return false;
  }
  if (prodigyApplicationBackgroundChildValid(plan.config) == false)
  {
    failure.assign("invalid plan: backgroundChildMemoryPercent must be 0, or between 1 and maxBackgroundChildMemoryPercent giving at least minBackgroundChildMemoryMB"_ctv);
    return false;
  }
  if (!plan.validVerticalScalerIncrements())
  {
    failure.assign("invalid plan: stateful vertical cpu increment cannot exceed 65535"_ctv);
    return false;
  }
  if (prodigyValidateDeploymentPlanMaximums(plan, failure) == false) return false;
  if (prodigyValidateDeploymentPlanPanels(plan, failure) == false) return false;
  if (!plan.statefulVerticalScalersKeepMemoryAndStorage())
  {
    failure.assign("invalid plan: a stateful vertical scaler cannot lower memory or storage; a smaller size is a plan update"_ctv);
    return false;
  }
  if (prodigyValidateTaskDeploymentPlan(plan, failure) == false) return false;
  if (prodigyValidateApplicationContainerPrivileges(plan, failure) == false) return false;
  if (plan.isStateful && plan.canaryCount > 0)
  {
    failure.assign("invalid plan: stateful canaries are not supported; use stateful blue-green topology rollout"_ctv);
    return false;
  }
  return true;
}
