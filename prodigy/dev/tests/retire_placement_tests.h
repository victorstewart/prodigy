#pragma once
#include <prodigy/brain/retire.placement.h>

static void testRetirePlacement(TestSuite& suite)
{
  Machine small, large;
  for (Machine *prototype : {&small, &large})
  {
    prototype->state = MachineState::deploying;
    prototype->nLogicalCores_available = 16;
    prototype->memoryMB_available = 4096;
    prototype->storageMB_available = 32768;
    prototype->storageCapacity.artifactMB = 16384;
    prototype->storageCapacity.dataMB = 16384;
  }
  ApplicationDeployment store;
  seedCommonPlan(store, true);
  std::vector<RetireMember> group(3, {&store, store.plan.config, 7});
  auto plan = calculateRetirePlacement(group, {}, {{&small, 3, 8}});
  suite.expect(plan.possible && plan.rentals[0] == 3 && plan.price == 24,
               "retire_three_displaced_replicas_need_three_fresh_racks");

  const uint32_t budget = 3, awaitingDeletion = 1;
  plan = calculateRetirePlacement(group, {}, {{&small, budget - awaitingDeletion, 8}});
  suite.expect(!plan.possible && !plan.inconclusive && plan.blocked == std::vector<size_t>{2} &&
               plan.extraBudget[0] == 1, "retire_undeleted_server_keeps_last_budget_slot");

  Rack rack;
  small.rack = &rack;
  plan = calculateRetirePlacement(group, {}, {{&small, 3, 8}});
  suite.expect(!plan.possible && !plan.inconclusive && !plan.extraBudget[0],
               "retire_one_shared_rack_cannot_host_three_replicas");
  store.racksByShardGroup[7].insert(&rack);
  plan = calculateRetirePlacement({group.front()}, {}, {{&small, 1, 4}, {&large, 1, std::nullopt}});
  suite.expect(plan.possible && !plan.price && plan.rentals[1] == 1,
               "retire_staying_replica_excludes_its_rack_and_missing_price_is_unknown");
  small.rack = nullptr;

  ApplicationDeployment app;
  seedCommonPlan(app, false);
  app.nTargetBase = 4;
  app.plan.config.storageMB = 0;
  std::vector<RetireMember> jobs(2, {&app, app.plan.config, 0});
  app.plan.stateless.maxPerMachineRatio = 0.25f;
  plan = calculateRetirePlacement(jobs, {}, {{&small, 2, 8}});
  suite.expect(plan.possible && plan.rentals[0] == 2, "retire_stateless_ratio_counts_planned_members");
  app.plan.stateless.maxPerMachineRatio = 1;
  small.storageCapacity.artifactMB = app.plan.config.filesystemMB;
  plan = calculateRetirePlacement(jobs, {}, {{&small, 2, 8}, {&large, 1, 12}});
  suite.expect(plan.possible && plan.price == 12 && plan.rentals[1] == 1,
               "retire_cheaper_pair_on_large_host_when_artifact_pool_limits_small");
  small.storageCapacity.artifactMB = 16384;

  Machine staying;
  staying.nLogicalCores_available = 16;
  staying.memoryMB_available = 4096;
  staying.storageMB_available = 32768;
  seedPlacementInventory(staying, 16384, 16384);
  app.countPerMachine[&staying] = 4;
  plan = calculateRetirePlacement(jobs, {&staying}, {{&small, 1, 8}});
  suite.expect(plan.possible && plan.price == 8 && app.countPerMachine.getIf(&staying) == 4,
               "retire_counts_existing_placements_without_modifying_them");
  app.countPerMachine.clear();

  // Many interchangeable placements precede one member that requires
  // a larger host. A single rental already proves the optimum.
  {
    Machine a, b, c;
    for (auto *host : {&a, &b, &c})
    {
      host->nLogicalCores_available = 32;
      host->memoryMB_available = 8192;
      host->storageMB_available = 32768;
      seedPlacementInventory(*host, 16384, 16384);
    }
    app.nTargetBase = 12;
    std::vector<RetireMember> crowd(12, {&app, app.plan.config, 0});
    crowd.back().config.memoryMB = 9216;
    large.memoryMB_available = 16384;
    plan = calculateRetirePlacement(crowd, {&a, &b, &c}, {{&large, 1, 16}});
    suite.expect(plan.possible && plan.price == 16 && plan.rentals[0] == 1,
                 "retire_proves_one_unavoidable_rental_without_enumerating_equivalent_hosts");
  }

  // Independent oracle: buy every allowed fleet and enumerate every assignment
  // to that fixed fleet. Only memory, CPU and budget can bind in these cases.
  std::mt19937 random(730);
  for (unsigned trial = 0; trial < 100; ++trial)
  {
    struct Capacity { int cores, memory; };
    auto shape = [&](Machine& machine) {
      machine.nLogicalCores_available = 1 + random() % 7;
      machine.memoryMB_available = 256 * (1 + random() % 7);
      return Capacity{machine.nLogicalCores_available, machine.memoryMB_available};
    };
    const auto free = shape(staying), a = shape(small), b = shape(large);
    const uint32_t limitA = random() % 3, limitB = random() % 3;
    const uint32_t priceA = 1 + random() % 8, priceB = 1 + random() % 8;
    app.nTargetBase = 1 + random() % 5;
    jobs.resize(app.nTargetBase, {&app, app.plan.config, 0});
    for (auto& job : jobs)
    {
      job.config.nLogicalCores = 1 + random() % 4;
      job.config.memoryMB = 256 * (1 + random() % 4);
    }
    uint32_t minimum = UINT32_MAX;
    for (uint32_t na = 0; na <= limitA; ++na)
      for (uint32_t nb = 0; nb <= limitB; ++nb)
      {
        std::vector<Capacity> fleet{free};
        fleet.insert(fleet.end(), na, a);
        fleet.insert(fleet.end(), nb, b);
        auto pack = [&](auto&& self, size_t index) -> bool {
          if (index == jobs.size()) return true;
          const auto& demand = jobs[index].config;
          for (auto& capacity : fleet)
          {
            const auto saved = capacity;
            capacity.cores -= int(demand.nLogicalCores);
            capacity.memory -= int(demand.memoryMB);
            if (capacity.cores >= 0 && capacity.memory >= 0 && self(self, index + 1)) return true;
            capacity = saved;
          }
          return false;
        };
        if (pack(pack, 0)) minimum = std::min(minimum, na * priceA + nb * priceB);
      }
    plan = calculateRetirePlacement(jobs, {&staying}, {{&small, limitA, priceA}, {&large, limitB, priceB}});
    suite.expect(!plan.inconclusive && plan.possible == (minimum != UINT32_MAX) &&
                 (!plan.possible || (plan.price == minimum && plan.rentals[0] <= limitA && plan.rentals[1] <= limitB)),
                 "retire_matches_exhaustive_small_fleet_oracle");
  }
}
