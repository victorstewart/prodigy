#!/usr/bin/env bash
# Plans and artifact of the whole-fleet tests' application
# (prodigy/dev/tests/fleet_probe_container.cpp). Source this file together with
# prodigy_dev_discombobulator_artifact_helpers.sh.
#
# The store starts with one shard group and adds a second as soon as every
# cluster that can be reached has room: its CPU rule always fires, and its
# members already count as large as the largest machine. That needs shared CPUs
# with "sharedCpuOvercommit": 2 in the cluster request, three machines with at
# least 4 cores, of which Prodigy keeps 2, and room on each for two members and
# a front.

# prodigy_dev_fleet_probe_store_plan APPLICATION ARCHITECTURE MACHINE_CORES
# MACHINE_CORES are those that a machine has for applications.
prodigy_dev_fleet_probe_store_plan() {
  jq -n --arg name "$1" --arg architecture "$2" --argjson cores "$3" '
    {name:$name,
     config:{type:"ApplicationType::stateful",architecture:$architecture,filesystemMB:64,storageMB:256,memoryMB:512,
             isolateCPUs:false,nLogicalCores:($cores - 0.9),msTilHealthy:2000,sTilHealthcheck:3,sTilKillable:30},
     useHostNetworkNamespace:false,apiCredentials:{requiredCredentialNames:[]},minimumSubscriberCapacity:1024,
     isStateful:true,stateful:{allowUpdateInPlace:true,neverShard:false,writerMode:"allMasters",maxShardGroups:2},
     verticalScalers:[{name:"runtime.container.cpu_util_pct",resource:"ScalingDimension::cpu",increment:1,percentile:50,
                       lookbackSeconds:15,minEvaluationIntervalSeconds:15,threshold:0.000001,direction:"upscale"}],
     fleet:{clusters:"every",replicate:true},
     canaryCount:0,canariesMustLiveForMinutes:1,moveConstructively:true,requiresDatacenterUniqueTag:true}'
}

# prodigy_dev_fleet_probe_front_plan APPLICATION STORE ARCHITECTURE ADDRESS PORT [IPV4_ADDRESS]
# Takes clients at ADDRESS, one of the fleet's shared IPv6 prefix, on PORT, TCP
# and UDP, in every cluster. With IPV4_ADDRESS, one of the shared IPv4 prefix, it
# takes them there on the same port too. The phone uses the next IPv6 port.
# Each cluster also answers TCP and UDP at its own IPv6 address on PORT+2.
prodigy_dev_fleet_probe_front_plan() {
  jq -n --arg name "$1" --arg service "\${service:$2/clients}" --arg architecture "$3" --arg address "$4" --argjson port "$5" --arg ipv4 "${6-}" '
    {name:$name,
     config:{type:"ApplicationType::stateless",architecture:$architecture,filesystemMB:64,storageMB:64,memoryMB:256,
             isolateCPUs:false,nLogicalCores:0.5,msTilHealthy:2000,sTilHealthcheck:3,sTilKillable:30},
     useHostNetworkNamespace:false,apiCredentials:{requiredCredentialNames:[]},minimumSubscriberCapacity:1024,
     isStateful:false,stateless:{nBase:3,maxPerRackRatio:1.0,maxPerMachineRatio:1.0,moveableDuringCompaction:true},
     subscriptions:[{service:$service,startAt:"ContainerState::scheduled",stopAt:"ContainerState::destroying",nature:"SubscriptionNature::all"}],
     wormholes:([(["ipv6",$address],["ipv4",$ipv4] | select(.[1] != "")) as [$family,$external] | ("TCP","UDP") as $layer |
                {name:("fleet-probe-" + ($layer | ascii_downcase) + "-" + $family),fleetAddress:$family,
                 externalAddress:$external,externalPort:$port,containerPort:$port,layer4:$layer,isQuic:false}] +
                [{name:"fleet-probe-quic-ipv6",fleetAddress:"ipv6",externalAddress:$address,
                  externalPort:($port+1),containerPort:($port+1),layer4:"UDP",isQuic:true}] +
                [("TCP","UDP") as $layer |
                 {name:("fleet-probe-" + ($layer | ascii_downcase) + "-cluster"),fleetAddress:"cluster",
                  externalPort:($port+2),containerPort:($port+2),layer4:$layer,isQuic:false}]),
     fleet:{clusters:"every"},
     canaryCount:0,canariesMustLiveForMinutes:1,moveConstructively:true,requiresDatacenterUniqueTag:false}'
}

# prodigy_dev_fleet_probe_artifact PROBE_BINARY EBPF_DIRECTORY ARCHITECTURE PROJECT_DIRECTORY OUTPUT
# One image serves as the store and as the front.
prodigy_dev_fleet_probe_artifact() {
  mkdir -p "$4"
  {
    echo "FROM scratch for $3"
    echo "COPY {bin} ./$(basename "$1") /root/fleet_probe"
    echo 'SURVIVE /root/fleet_probe'
  } >"$4/FleetProbe.DiscombobuFile"
  prodigy_dev_write_common_prodigy_assets "$4/FleetProbe.DiscombobuFile"
  echo 'EXECUTE ["/root/fleet_probe"]' >>"$4/FleetProbe.DiscombobuFile"
  prodigy_dev_run_discombobulator_build "$4" "$4/FleetProbe.DiscombobuFile" "$5" "bin=$(dirname "$1")" "ebpf=$2"
}
