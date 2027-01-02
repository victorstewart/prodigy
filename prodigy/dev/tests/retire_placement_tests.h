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

  // The search limit ends before these are proven cheapest. The first plan
  // that it found still counts.
  {
    Machine host;
    host.state = MachineState::deploying;
    host.nLogicalCores_available = 16;
    host.memoryMB_available = 8192;
    host.storageMB_available = 65536;
    host.storageCapacity.artifactMB = 32768;
    host.storageCapacity.dataMB = 32768;
    app.plan.config.nLogicalCores = 1;
    app.plan.config.memoryMB = 256;
    app.nTargetBase = 1000;
    for (const auto& [machines, name] : {std::pair {3u, "retire_27_members_find_their_3_rentals"}, std::pair {6u, "retire_54_members_find_their_6_rentals"}})
    {
      std::vector<RetireMember> displaced;
      for (uint32_t machine = 0; machine < machines; ++machine)
      {
        displaced.push_back({&store, store.plan.config, 20 + machine / 3});
        displaced.insert(displaced.end(), 8, {&app, app.plan.config, 0});
      }
      plan = calculateRetirePlacement(displaced, {}, {{&host, machines + 1, std::nullopt}});
      suite.expect(plan.possible && plan.rentals[0] == machines && !plan.price, name);
    }

    // A large member needs a host with at most eight small ones, and only
    // eight on each of the three hosts leave room for all.
    std::vector<RetireMember> displaced(24, {&app, app.plan.config, 0});
    displaced.insert(displaced.end(), 3, {&app, app.plan.config, 0});
    for (size_t index = 24; index < displaced.size(); ++index) displaced[index].config.memoryMB = 6144;
    plan = calculateRetirePlacement(displaced, {}, {{&host, 3, std::nullopt}});
    suite.expect(!plan.possible && plan.inconclusive, "retire_limit_without_a_plan_proves_nothing");
    sortRetireMembersForPlacement(displaced);
    plan = calculateRetirePlacement(displaced, {}, {{&host, 3, std::nullopt}});
    suite.expect(plan.possible && plan.rentals[0] == 3, "retire_large_members_are_placed_first");
    displaced.push_back({&store, store.plan.config, 20});
    sortRetireMembersForPlacement(displaced);
    suite.expect(displaced[0].deployment == &store && displaced[1].config.memoryMB == 6144 && displaced.back().config.memoryMB == 256,
                 "retire_stores_are_placed_before_larger_apps");

    // The limit ends a search long before it has tried every type for every
    // member. Neither the order of the catalogue nor the size of the largest
    // type may decide which plan it finds.
    Machine little, big, roomy;
    for (Machine *prototype : {&little, &big, &roomy})
    {
      prototype->state = MachineState::deploying;
      prototype->storageMB_available = 262144;
      prototype->storageCapacity.artifactMB = 131072;
      prototype->storageCapacity.dataMB = 131072;
    }
    little.nLogicalCores_available = roomy.nLogicalCores_available = 4;
    little.memoryMB_available = 2048;
    big.nLogicalCores_available = 32;
    big.memoryMB_available = 16384;
    roomy.memoryMB_available = 65536;
    displaced.clear();
    for (uint32_t worker = 0; worker < 3; ++worker)
    {
      displaced.push_back({&store, store.plan.config, 20});
      displaced.insert(displaced.end(), 20, {&app, app.plan.config, 0});
    }
    sortRetireMembersForPlacement(displaced);
    for (Machine *other : {&little, &roomy})
      for (const bool bigFirst : {false, true})
      {
        std::vector<RetireType> types(2, {&big, 100, std::nullopt});
        types[bigFirst].prototype = other;
        plan = calculateRetirePlacement(displaced, {}, types);
        suite.expect(plan.possible && plan.rentals[!bigFirst] == 3 && !plan.rentals[bigFirst],
                     other == &little ? "retire_catalogue_order_does_not_decide_the_plan" : "retire_every_type_leads_a_search");
      }

    // These members fill the staying machines exactly. The limit ends the
    // search before it finds that, and the plan that rents a machine says so.
    const auto exact = std::make_unique<Machine[]>(4);
    std::vector<Machine *> filled;
    for (size_t index = 0; index < 4; ++index)
    {
      exact[index].state = MachineState::healthy;
      exact[index].nLogicalCores_available = 9;
      exact[index].memoryMB_available = 6 * 256;
      exact[index].storageMB_available = 65536;
      seedPlacementInventory(exact[index], 32768, 32768);
      filled.push_back(&exact[index]);
    }
    displaced.assign(24, {&app, app.plan.config, 0});
    for (size_t index = 0; index < 12; ++index) displaced[index].config.nLogicalCores = 2;
    plan = calculateRetirePlacement(displaced, filled, {{&big, 1, std::nullopt}});
    suite.expect(plan.possible && plan.inconclusive && plan.rentals[0] == 1, "retire_limited_plan_may_rent_more_than_needed");

    // One member too many for two machines. The first search may take as long
    // as it could alone, so types that are sold out leave the proof intact.
    for (size_t index = 0; index < 2; ++index)
    {
      exact[index].nLogicalCores_available = 64;
      exact[index].memoryMB_available = 6 * 256;
    }
    displaced.assign(13, {&app, app.plan.config, 0});
    for (const size_t soldOut : {1, 16})
    {
      plan = calculateRetirePlacement(displaced, {&exact[0], &exact[1]}, std::vector<RetireType>(soldOut, {&big, 0, std::nullopt}));
      suite.expect(!plan.possible && !plan.inconclusive, "retire_more_types_do_not_lose_a_proof");
    }

    // One look at every full machine for each member already takes more than
    // the limit allows.
    const auto full = std::make_unique<Machine[]>(100);
    std::vector<Machine *> existing;
    for (size_t index = 0; index < 100; ++index)
    {
      full[index].state = MachineState::healthy;
      existing.push_back(&full[index]);
    }
    host.nLogicalCores_available = 250;
    host.memoryMB_available = 250 * 256;
    plan = calculateRetirePlacement(std::vector<RetireMember>(1000, {&app, app.plan.config, 0}), existing, {{&host, 5, std::nullopt}});
    suite.expect(plan.possible && plan.rentals[0] == 4, "retire_first_plan_of_a_large_cluster_is_not_limited");
  }

  // Independent oracle: buy every allowed fleet and enumerate every assignment
  // to that fixed fleet. Only memory, CPU and budget can bind in these cases.
  small.slug = "small"_ctv;
  large.slug = "large"_ctv;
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
    const auto swapped = calculateRetirePlacement(jobs, {&staying}, {{&large, limitB, priceB}, {&small, limitA, priceA}});
    suite.expect(swapped.possible == plan.possible && swapped.rentals[0] == plan.rentals[1] && swapped.rentals[1] == plan.rentals[0] &&
                     swapped.extraBudget[0] == plan.extraBudget[1] && swapped.extraBudget[1] == plan.extraBudget[0],
                 "retire_plan_does_not_depend_on_the_catalogue");
  }
}
