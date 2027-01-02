#include <prodigy/dev/tests/test_scratch.h>
#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main
#undef PRODIGY_MOTHERSHIP_TEST_ACCESS

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

class ScriptedGcpPricingClient
{
public:

  using Operation = ProdigyHostHttpOperation;
  Operation::Callback callback;
  Operation::Ticket ticket;
  Vector<Operation::Request> requests;

  static Operation::Ticket submit(void *context, Operation::Request&& request, Operation::Callback callback)
  {
    ScriptedGcpPricingClient& client = *static_cast<ScriptedGcpPricingClient *>(context);
    client.ticket = {client.ticket.identifier + 1, 1};
    client.callback = callback;
    client.requests.push_back(std::move(request));
    return client.ticket;
  }

  static bool cancel(void *, Operation::Ticket)
  {
    return true;
  }

  Operation::Submission submission(void)
  {
    return {this, submit, cancel};
  }

  void complete(const String& body,
                MultiCurlClient::Status status = MultiCurlClient::Status::success,
                long statusCode = 200)
  {
    Operation::Result result;
    result.status = status;
    result.statusCode = statusCode;
    result.body.assign(body);
    Operation::Callback completion = callback;
    completion.function(completion.context, ticket, std::move(result));
  }
};

static bool pricingRequestHasBearer(const MultiCurlClient::Request& request, const String& token)
{
  String expected;
  expected.snprintf<"Bearer {}"_ctv>(token);
  for (const MultiCurlClient::Header& header : request.headers)
  {
    if (header.name == "Authorization"_ctv && header.value == expected)
    {
      return true;
    }
  }
  return false;
}

static String paddedPricingPage(const String& nextPageToken)
{
  String page;
  if (nextPageToken.empty())
  {
    page.assign("{}"_ctv);
  }
  else
  {
    page.append("{\"nextPageToken\":\""_ctv);
    page.append(nextPageToken);
    page.append("\"}"_ctv);
  }
  page.reserve(MothershipGcpPricingHttp::maximumResponseBytes);
  const uint64_t padding = MothershipGcpPricingHttp::maximumResponseBytes - page.size();
  std::memset(page.pend(), ' ', padding);
  page.advance(padding);
  return page;
}

static void testGcpPricingHttp(TestSuite& suite)
{
  const MultiCurlClient::TimePoint deadline = MultiCurlClient::Clock::now() + std::chrono::minutes(1);
  ScriptedGcpPricingClient client;
  CoroutineStack stack;
  Vector<String> responses;
  String failure;
  MothershipGcpPricingHttp http(client.submission(), "pricing-token"_ctv, deadline);
  http.fetchPages(&stack,
                  "compute.googleapis.com"_ctv,
                  "https://compute.googleapis.com/compute/v1/projects/p/zones/z/machineTypes"_ctv,
                  responses,
                  failure);
  suite.expect(stack.hasSuspendedCoroutines() && client.requests.size() == 1,
               "gcp_pricing_first_page_suspends");
  if (client.requests.size() == 1)
  {
    const MultiCurlClient::Request& request = client.requests[0];
    suite.expect(request.resolveHost == "compute.googleapis.com"_ctv &&
                     request.authority == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredScheme == "https"_ctv &&
                     request.originPolicy.requiredHost == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredAuthority == "compute.googleapis.com"_ctv &&
                     request.originPolicy.requiredService == "443"_ctv &&
                     request.originPolicy.requiredResolveHost == "compute.googleapis.com"_ctv,
                 "gcp_pricing_compute_origin_pinned");
    suite.expect(request.overallDeadline == deadline &&
                     request.responseBytes == MothershipGcpPricingHttp::maximumResponseBytes &&
                     pricingRequestHasBearer(request, "pricing-token"_ctv),
                 "gcp_pricing_absolute_deadline_response_cap_and_token");
  }
  client.complete("{\"items\":[],\"nextPageToken\":\"next page\"}"_ctv);
  suite.expect(stack.hasSuspendedCoroutines() && client.requests.size() == 2 &&
                   client.requests[1].url ==
                       "https://compute.googleapis.com/compute/v1/projects/p/zones/z/machineTypes?pageToken=next%20page"_ctv,
               "gcp_pricing_paginates_with_encoded_token");
  client.complete("{\"items\":[]}"_ctv);
  suite.expect(stack.hasSuspendedCoroutines() == false && responses.size() == 2 && failure.empty(),
               "gcp_pricing_pagination_completes");

  ScriptedGcpPricingClient billingClient;
  CoroutineStack billingStack;
  MothershipGcpPricingHttp billingHttp(billingClient.submission(), "pricing-token"_ctv, deadline);
  billingHttp.fetchPages(&billingStack,
                         "cloudbilling.googleapis.com"_ctv,
                         "https://cloudbilling.googleapis.com/v1/services/x/skus"_ctv,
                         responses,
                         failure);
  suite.expect(billingClient.requests.size() == 1 &&
                   billingClient.requests[0].originPolicy.requiredHost == "cloudbilling.googleapis.com"_ctv,
               "gcp_pricing_billing_origin_pinned");
  billingClient.complete("{}"_ctv);

  ScriptedGcpPricingClient repeatedClient;
  CoroutineStack repeatedStack;
  MothershipGcpPricingHttp repeatedHttp(repeatedClient.submission(), "pricing-token"_ctv, deadline);
  repeatedHttp.fetchPages(&repeatedStack,
                          "compute.googleapis.com"_ctv,
                          "https://compute.googleapis.com/list"_ctv,
                          responses,
                          failure);
  repeatedClient.complete("{\"nextPageToken\":\"same\"}"_ctv);
  repeatedClient.complete("{\"nextPageToken\":\"same\"}"_ctv);
  suite.expect(repeatedClient.requests.size() == 2 &&
                   failure == "GCP pricing page token repeated"_ctv,
               "gcp_pricing_repeated_token_rejected");

  ScriptedGcpPricingClient expiredClient;
  CoroutineStack expiredStack;
  MothershipGcpPricingHttp expiredHttp(expiredClient.submission(),
                                       "pricing-token"_ctv,
                                       MultiCurlClient::Clock::now() - std::chrono::seconds(1));
  expiredHttp.fetchPages(&expiredStack,
                         "compute.googleapis.com"_ctv,
                         "https://compute.googleapis.com/list"_ctv,
                         responses,
                         failure);
  suite.expect(expiredClient.requests.empty() &&
                   failure == "GCP pricing survey deadline exceeded"_ctv,
               "gcp_pricing_deadline_rejected_before_submission");

  bytell_hash_set<String> seen;
  seen.insert("seen"_ctv);
  String oversizedToken;
  for (uint32_t index = 0; index <= MothershipGcpPricingHttp::maximumPageTokenBytes; ++index)
  {
    oversizedToken.append('x');
  }
  suite.expect(MothershipGcpPricingHttp::pagePermitted(MothershipGcpPricingHttp::maximumPages,
                                                       0,
                                                       {},
                                                       {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0,
                                                           MothershipGcpPricingHttp::maximumTotalResponseBytes + 1,
                                                           {},
                                                           {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0, 0, oversizedToken, {}) == false &&
                   MothershipGcpPricingHttp::pagePermitted(0, 0, "seen"_ctv, seen) == false,
               "gcp_pricing_page_total_token_and_repeat_caps");

  ScriptedGcpPricingClient aggregateClient;
  CoroutineStack aggregateStack;
  MothershipGcpPricingHttp aggregateHttp(aggregateClient.submission(), "pricing-token"_ctv, deadline);
  Vector<String> computeResponses;
  aggregateHttp.fetchPages(&aggregateStack,
                           "compute.googleapis.com"_ctv,
                           "https://compute.googleapis.com/list"_ctv,
                           computeResponses,
                           failure);
  for (uint32_t pageIndex = 0; pageIndex < 4; ++pageIndex)
  {
    String nextPageToken;
    if (pageIndex < 3)
    {
      nextPageToken.assign("compute-"_ctv);
      nextPageToken.append(String(pageIndex + 1));
    }
    aggregateClient.complete(paddedPricingPage(nextPageToken));
    if (failure.empty() == false || (pageIndex < 3 && aggregateStack.hasSuspendedCoroutines() == false))
    {
      basics_log("GCP pricing compute aggregate stopped page=%u failure=%s requests=%llu responses=%llu\n",
                 pageIndex,
                 failure.c_str(),
                 (unsigned long long)aggregateClient.requests.size(),
                 (unsigned long long)computeResponses.size());
      break;
    }
  }
  suite.expect(aggregateStack.hasSuspendedCoroutines() == false && computeResponses.size() == 4 &&
                   failure.empty(),
               "gcp_pricing_compute_pages_consume_shared_budget");

  Vector<String> aggregateBillingResponses;
  aggregateHttp.fetchPages(&aggregateStack,
                           "cloudbilling.googleapis.com"_ctv,
                           "https://cloudbilling.googleapis.com/list"_ctv,
                           aggregateBillingResponses,
                           failure);
  for (uint32_t pageIndex = 0; pageIndex < 4; ++pageIndex)
  {
    String nextPageToken;
    nextPageToken.assign("billing-"_ctv);
    nextPageToken.append(String(pageIndex + 1));
    aggregateClient.complete(paddedPricingPage(nextPageToken));
    if (failure.empty() == false && pageIndex < 3)
    {
      basics_log("GCP pricing billing aggregate stopped page=%u failure=%s requests=%llu responses=%llu\n",
                 pageIndex,
                 failure.c_str(),
                 (unsigned long long)aggregateClient.requests.size(),
                 (unsigned long long)aggregateBillingResponses.size());
      break;
    }
  }
  suite.expect(aggregateClient.requests.size() == 8 &&
                   aggregateBillingResponses.size() == 4 &&
                   aggregateStack.hasSuspendedCoroutines() == false &&
                   failure == "GCP pricing retained response limit exceeded"_ctv,
               "gcp_pricing_exact_aggregate_cap_blocks_next_origin_request");
}

class ScopedEnvVar {
private:

  String name = {};
  String previousValue = {};
  bool hadPreviousValue = false;

public:

  ScopedEnvVar(const char *envName, const char *value)
  {
    name.assign(envName);
    if (const char *previous = getenv(envName); previous && previous[0] != '\0')
    {
      previousValue.assign(previous);
      hadPreviousValue = true;
    }

    setenv(envName, value, 1);
  }

  ~ScopedEnvVar()
  {
    if (hadPreviousValue)
    {
      setenv(name.c_str(), previousValue.c_str(), 1);
    }
    else
    {
      unsetenv(name.c_str());
    }
  }
};

static ProviderMachineOffer makeProviderOffer(const String& type, MachineConfig::MachineKind kind, double hourlyUSD)
{
  ProviderMachineOffer offer = {};
  offer.provider = ProdigyEnvironmentKind::aws;
  offer.providerScope = "us-east-1"_ctv;
  offer.country = "United States"_ctv;
  offer.region = "us-east-1"_ctv;
  offer.zone = "us-east-1a"_ctv;
  offer.providerMachineType = type;
  offer.lifetime = MachineLifetime::ondemand;
  offer.kind = kind;
  offer.nLogicalCores = 8;
  offer.nMemoryMB = 32'768;
  offer.nStorageMB = 262'144;
  offer.nicSpeedMbps = 25'000;
  offer.providesHostPublic4 = true;
  offer.hasInternetAccess = true;
  offer.hourlyUSD = hourlyUSD;
  return offer;
}

static MothershipProviderMachineOffer makeSurveyedOffer(const String& type, MachineConfig::MachineKind kind, uint64_t hourlyMicrousd)
{
  MothershipProviderMachineOffer offer = {};
  offer.provider = MothershipClusterProvider::aws;
  offer.providerScope = "us-east-1"_ctv;
  offer.country = "United States"_ctv;
  offer.region = "us-east-1"_ctv;
  offer.zone = "us-east-1a"_ctv;
  offer.providerMachineType = type;
  offer.billingModel = ProviderMachineBillingModel::hourly;
  offer.kind = kind;
  offer.nLogicalCores = 8;
  offer.nMemoryMB = 32u * 1024u;
  offer.nStorageMBDefault = 100u * 1024u;
  offer.nicSpeedMbps = 25'000;
  offer.providesHostPublic4 = true;
  offer.hourlyMicrousd = hourlyMicrousd;
  offer.priceCompleteness = MothershipProviderOfferPriceCompleteness::computeStorageNetwork;
  return offer;
}

static bool selectionVectorContainsType(const Vector<MothershipMachineOfferSelection>& selections, const String& providerMachineType, uint32_t expectedCount);

static MothershipPlanningApplication makePlanningApplication(const char *architecture)
{
  String json = {};
  json.snprintf<"[{\"name\":\"web\",\"instances\":1,\"config\":{\"architecture\":\"{}\",\"nLogicalCores\":1,\"memoryMB\":512,\"filesystemMB\":512}}]"_ctv>(String(architecture));
  json.need(simdjson::SIMDJSON_PADDING);
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  Vector<MothershipPlanningApplication> applications = {};
  if (parser.parse(json.data(), json.size()).get(doc) != simdjson::SUCCESS ||
      mothershipParsePricingPlanningApplicationsJSON(doc, applications, nullptr) == false || applications.size() != 1)
  {
    return {};
  }
  return applications[0];
}

// Applications parsed from a request always name an architecture, so offers
// that do not carry theirs can never host one.
static void testPricingArchitecture(TestSuite& suite)
{
  auto parse = [](simdjson::dom::parser& parser, const char *text, simdjson::dom::element& value) {
    return parser.parse(std::string(text)).get(value) == simdjson::SUCCESS;
  };
  simdjson::dom::parser parser;
  simdjson::dom::element value;
  suite.expect(parse(parser, R"({"physicalProcessor":"AWS Graviton3 Processor","processorArchitecture":"64-bit"})", value) &&
                   mothershipAwsOfferArchitecture(value) == MachineCpuArchitecture::aarch64,
               "pricing_aws_graviton_is_aarch64");
  suite.expect(parse(parser, R"json({"physicalProcessor":"Intel Xeon Platinum 8259 (Cascade Lake)"})json", value) &&
                   mothershipAwsOfferArchitecture(value) == MachineCpuArchitecture::x86_64,
               "pricing_aws_xeon_is_x86_64");
  suite.expect(parse(parser, R"({"processorArchitecture":"64-bit"})", value) &&
                   mothershipAwsOfferArchitecture(value) == MachineCpuArchitecture::unknown,
               "pricing_aws_without_processor_is_unknown");
  suite.expect(parse(parser, R"({"capabilities":[{"name":"vCPUs","value":"4"},{"name":"CpuArchitectureType","value":"Arm64"}]})", value) &&
                   mothershipAzureOfferArchitecture(value) == MachineCpuArchitecture::aarch64,
               "pricing_azure_arm64_is_aarch64");
  suite.expect(parse(parser, R"({"capabilities":[{"name":"CpuArchitectureType","value":"x64"}]})", value) &&
                   mothershipAzureOfferArchitecture(value) == MachineCpuArchitecture::x86_64,
               "pricing_azure_x64_is_x86_64");

  MothershipProviderScopeTarget target = {};
  target.provider = MothershipClusterProvider::aws;
  target.providerScope = "us-east-1"_ctv;

  MothershipProviderMachineOffer arm = makeSurveyedOffer("m7g.2xlarge"_ctv, MachineConfig::MachineKind::vm, 300'000);
  arm.architecture = MachineCpuArchitecture::aarch64;
  MothershipProviderMachineOffer x86 = makeSurveyedOffer("m5.2xlarge"_ctv, MachineConfig::MachineKind::vm, 384'000);
  x86.architecture = MachineCpuArchitecture::x86_64;
  MothershipProviderMachineOffer cheaperX86 = x86;
  cheaperX86.providerMachineType = "m7a.2xlarge"_ctv;
  cheaperX86.hourlyMicrousd = 380'000;
  Vector<MothershipProviderMachineOffer> offers = {};
  offers.push_back(arm);
  offers.push_back(x86);
  offers.push_back(cheaperX86);

  MothershipClusterRecommendationRequest request = {};
  request.country = "United States"_ctv;
  request.minMachines = 3;
  request.applications.push_back(makePlanningApplication("x86_64"));
  MothershipClusterRecommendation recommendation = {};
  suite.expect(mothershipRecommendClusterForApplications(request, offers, target, recommendation) &&
                   recommendation.machineSelections.size() == 1 &&
                   selectionVectorContainsType(recommendation.machineSelections, "m7a.2xlarge"_ctv, 3),
               "pricing_recommendation_keeps_one_architecture");

  request.applications.push_back(makePlanningApplication("aarch64"));
  suite.expect(mothershipRecommendClusterForApplications(request, offers, target, recommendation) == false && recommendation.failure.size() > 0,
               "pricing_recommendation_refuses_mixed_architectures");

  // The estimate names a type the recommendation would never pick.
  MothershipClusterCostEstimateRequest estimated = {};
  estimated.country = "United States"_ctv;
  estimated.applications.push_back(makePlanningApplication("x86_64"));
  MothershipMachineOfferSelection selection = {};
  selection.providerMachineType = "m5.2xlarge"_ctv;
  selection.count = 1;
  estimated.machines.push_back(selection);
  MothershipClusterHourlyEstimate estimate = {};
  suite.expect(mothershipEstimateClusterHourlyCost(estimated, offers, estimate) && estimate.fits, "pricing_estimate_fits_matching_architecture");
  estimated.machines[0].providerMachineType = "m7g.2xlarge"_ctv;
  estimate = {};
  suite.expect((mothershipEstimateClusterHourlyCost(estimated, offers, estimate) && estimate.fits) == false, "pricing_estimate_refuses_other_architecture");
}

static void testAwsAttributeTexts(TestSuite& suite)
{
  suite.expect(mothershipParseNetworkPerformanceMbps("4x 100 Gigabit"_ctv) == 400'000 &&
                   mothershipParseNetworkPerformanceMbps("8x100 Gigabit"_ctv) == 800'000 &&
                   mothershipParseNetworkPerformanceMbps("100 Gigabit"_ctv) == 100'000 &&
                   mothershipParseNetworkPerformanceMbps("12.5 Gigabit"_ctv) == 12'500 &&
                   mothershipParseNetworkPerformanceMbps("4x Gigabit"_ctv) == 0 &&
                   mothershipParseNetworkPerformanceMbps("High"_ctv) == 0,
               "pricing_aws_network_text_counts_every_card");

  uint32_t memoryMB = 0;
  suite.expect(mothershipParseMemoryTextMB("1,952 GiB"_ctv, memoryMB) && memoryMB == 1952u * 1024u &&
                   mothershipParseMemoryTextMB("30.5 GiB"_ctv, memoryMB) && memoryMB == 31'232u,
               "pricing_aws_memory_text_groups_thousands");
  suite.expect(mothershipParseMemoryTextMB("1,95 GiB"_ctv, memoryMB) == false && mothershipParseMemoryTextMB("1,9520 GiB"_ctv, memoryMB) == false,
               "pricing_aws_memory_text_refuses_other_commas");
}

struct MothershipTestRegion {
  const char *region;
  const char *country;
};

static void expectRegionCountry(TestSuite& suite, const char *provider, const MothershipTestRegion& expected, bool (*resolve)(const String&, String&))
{
  String key = {};
  String display = {};
  const bool known = resolve(String(expected.region), key);
  mothershipCountryDisplayFromKey(key, display);
  String name = {};
  name.snprintf<"pricing_{}_region_country_{}"_ctv>(String(provider), String(expected.region));
  suite.expect(known && mothershipTextEqualsCString(display, expected.country) && mothershipCountryMatchesRequested(String(expected.country), key.c_str()), name.c_str());
}

// The regions and geographies that AWS documents for an ordinary account.
static void testAwsRegionCountries(TestSuite& suite)
{
  constexpr static MothershipTestRegion regions[] = {
      {"us-east-1",      "United States"       },
      {"us-east-2",      "United States"       },
      {"us-west-1",      "United States"       },
      {"us-west-2",      "United States"       },
      {"af-south-1",     "South Africa"        },
      {"ap-east-1",      "Hong Kong"           },
      {"ap-south-2",     "India"               },
      {"ap-southeast-3", "Indonesia"           },
      {"ap-southeast-5", "Malaysia"            },
      {"ap-southeast-4", "Australia"           },
      {"ap-south-1",     "India"               },
      {"ap-southeast-6", "New Zealand"         },
      {"ap-northeast-3", "Japan"               },
      {"ap-northeast-2", "South Korea"         },
      {"ap-southeast-1", "Singapore"           },
      {"ap-southeast-2", "Australia"           },
      {"ap-east-2",      "Taiwan"              },
      {"ap-southeast-7", "Thailand"            },
      {"ap-northeast-1", "Japan"               },
      {"ca-central-1",   "Canada"              },
      {"ca-west-1",      "Canada"              },
      {"eu-central-1",   "Germany"             },
      {"eu-west-1",      "Ireland"             },
      {"eu-west-2",      "United Kingdom"      },
      {"eu-south-1",     "Italy"               },
      {"eu-west-3",      "France"              },
      {"eu-south-2",     "Spain"               },
      {"eu-north-1",     "Sweden"              },
      {"eu-central-2",   "Switzerland"         },
      {"il-central-1",   "Israel"              },
      {"mx-central-1",   "Mexico"              },
      {"me-south-1",     "Bahrain"             },
      {"me-central-1",   "United Arab Emirates"},
      {"sa-east-1",      "Brazil"              }
  };
  for (const MothershipTestRegion& region : regions) expectRegionCountry(suite, "aws", region, mothershipResolveAwsRegionCountry);
}

// Every region in https://docs.cloud.google.com/compute/docs/regions-zones
static void testGcpRegionCountries(TestSuite& suite)
{
  constexpr static MothershipTestRegion regions[] = {
      {"africa-south1",           "South Africa"  },
      {"asia-east1",              "Taiwan"        },
      {"asia-east2",              "Hong Kong"     },
      {"asia-northeast1",         "Japan"         },
      {"asia-northeast2",         "Japan"         },
      {"asia-northeast3",         "South Korea"   },
      {"asia-south1",             "India"         },
      {"asia-south2",             "India"         },
      {"asia-southeast1",         "Singapore"     },
      {"asia-southeast2",         "Indonesia"     },
      {"asia-southeast3",         "Thailand"      },
      {"australia-southeast1",    "Australia"     },
      {"australia-southeast2",    "Australia"     },
      {"europe-central2",         "Poland"        },
      {"europe-north1",           "Finland"       },
      {"europe-north2",           "Sweden"        },
      {"europe-southwest1",       "Spain"         },
      {"europe-west1",            "Belgium"       },
      {"europe-west10",           "Germany"       },
      {"europe-west12",           "Italy"         },
      {"europe-west2",            "United Kingdom"},
      {"europe-west3",            "Germany"       },
      {"europe-west4",            "Netherlands"   },
      {"europe-west6",            "Switzerland"   },
      {"europe-west8",            "Italy"         },
      {"europe-west9",            "France"        },
      {"me-central1",             "Qatar"         },
      {"me-central2",             "Saudi Arabia"  },
      {"me-west1",                "Israel"        },
      {"northamerica-northeast1", "Canada"        },
      {"northamerica-northeast2", "Canada"        },
      {"northamerica-south1",     "Mexico"        },
      {"southamerica-east1",      "Brazil"        },
      {"southamerica-west1",      "Chile"         },
      {"us-central1",             "United States" },
      {"us-east1",                "United States" },
      {"us-east4",                "United States" },
      {"us-east5",                "United States" },
      {"us-south1",               "United States" },
      {"us-west1",                "United States" },
      {"us-west2",                "United States" },
      {"us-west3",                "United States" },
      {"us-west4",                "United States" }
  };
  for (const MothershipTestRegion& region : regions) expectRegionCountry(suite, "gcp", region, mothershipResolveGcpRegionCountry);
}

// Every region in https://learn.microsoft.com/en-us/azure/reliability/regions-list
static void testAzureRegionCountries(TestSuite& suite)
{
  constexpr static MothershipTestRegion regions[] = {
      {"australiacentral",   "Australia"           },
      {"australiacentral2",  "Australia"           },
      {"australiaeast",      "Australia"           },
      {"australiasoutheast", "Australia"           },
      {"austriaeast",        "Austria"             },
      {"belgiumcentral",     "Belgium"             },
      {"brazilsouth",        "Brazil"              },
      {"brazilsoutheast",    "Brazil"              },
      {"canadacentral",      "Canada"              },
      {"canadaeast",         "Canada"              },
      {"centralindia",       "India"               },
      {"centralus",          "United States"       },
      {"chilecentral",       "Chile"               },
      {"denmarkeast",        "Denmark"             },
      {"eastasia",           "Hong Kong"           },
      {"eastus",             "United States"       },
      {"eastus2",            "United States"       },
      {"francecentral",      "France"              },
      {"francesouth",        "France"              },
      {"germanynorth",       "Germany"             },
      {"germanywestcentral", "Germany"             },
      {"indiasouthcentral",  "India"               },
      {"indonesiacentral",   "Indonesia"           },
      {"israelcentral",      "Israel"              },
      {"italynorth",         "Italy"               },
      {"japaneast",          "Japan"               },
      {"japanwest",          "Japan"               },
      {"koreacentral",       "South Korea"         },
      {"koreasouth",         "South Korea"         },
      {"malaysiawest",       "Malaysia"            },
      {"mexicocentral",      "Mexico"              },
      {"newzealandnorth",    "New Zealand"         },
      {"northcentralus",     "United States"       },
      {"northeurope",        "Ireland"             },
      {"norwayeast",         "Norway"              },
      {"norwaywest",         "Norway"              },
      {"polandcentral",      "Poland"              },
      {"qatarcentral",       "Qatar"               },
      {"saudiarabiaeast",    "Saudi Arabia"        },
      {"southafricanorth",   "South Africa"        },
      {"southafricawest",    "South Africa"        },
      {"southcentralus",     "United States"       },
      {"southindia",         "India"               },
      {"southeastasia",      "Singapore"           },
      {"southeastasia3",     "Malaysia"            },
      {"spaincentral",       "Spain"               },
      {"swedencentral",      "Sweden"              },
      {"switzerlandnorth",   "Switzerland"         },
      {"switzerlandwest",    "Switzerland"         },
      {"taiwannorth",        "Taiwan"              },
      {"uaecentral",         "United Arab Emirates"},
      {"uaenorth",           "United Arab Emirates"},
      {"uksouth",            "United Kingdom"      },
      {"ukwest",             "United Kingdom"      },
      {"westcentralus",      "United States"       },
      {"westeurope",         "Netherlands"         },
      {"westindia",          "India"               },
      {"westus",             "United States"       },
      {"westus2",            "United States"       },
      {"westus3",            "United States"       }
  };
  for (const MothershipTestRegion& region : regions) expectRegionCountry(suite, "azure", region, mothershipResolveAzureLocationCountry);
}

// Azure's public price list for eastus.
static void testAzureDiskTierPrices(TestSuite& suite)
{
  simdjson::dom::parser parser;
  simdjson::dom::element item = {};
  MothershipStoragePricingTier tier = {};
  auto priced = [&](const char *product, const char *meter, const char *unit, const char *price) {
    String json = {};
    json.snprintf<"{\"productName\":\"{}\",\"meterName\":\"{}\",\"unitOfMeasure\":\"{}\",\"retailPrice\":{}}"_ctv>(
        String(product), String(meter), String(unit), String(price));
    return parser.parse(json.c_str(), json.size()).get(item) == simdjson::SUCCESS && mothershipAzureStandardSSDTierPrice(item, tier);
  };
  const char *standard = "Standard SSD Managed Disks";
  suite.expect(priced(standard, "E10 LRS Disk", "1/Month", "9.6") && tier.capacityGB == 128 && tier.hourlyMicrousd == 13'151 &&
                   priced(standard, "E1 LRS Disk", "1/Month", "0.3") && tier.capacityGB == 4 && tier.hourlyMicrousd == 411,
               "pricing_azure_disk_tier_costs_one_whole_disk");
  suite.expect(priced(standard, "E10 LRS Disk Mount", "1/Month", "0.91") == false &&
                   priced(standard, "E10 LRS Disk Operations", "10K", "0.002") == false &&
                   priced(standard, "E10 ZRS Disk", "1/Month", "14.4") == false &&
                   priced("Premium SSD Managed Disks", "P10 LRS Disk", "1/Month", "19.71") == false,
               "pricing_azure_disk_tier_ignores_other_meters");
}

static void testGcpOffers(TestSuite& suite)
{
  Vector<String> machineTypes = {};
  machineTypes.push_back(R"({"items":[
    {"name":"n2-standard-4","guestCpus":4,"memoryMb":16384,"architecture":"X86_64"},
    {"name":"n2d-standard-4","guestCpus":4,"memoryMb":16384,"architecture":"X86_64"},
    {"name":"n2-highcpu-4","guestCpus":4,"memoryMb":4096,"architecture":"X86_64"},
    {"name":"t2a-standard-4","guestCpus":4,"memoryMb":16384,"architecture":"ARM64"}]})"_ctv);
  auto sku = [](const char *description, const char *nanos) {
    String text = {};
    text.snprintf<"{\"description\":\"{}\",\"serviceRegions\":[\"us-central1\"],\"category\":{\"usageType\":\"OnDemand\"},\"pricingInfo\":[{\"pricingExpression\":{\"tieredRates\":[{\"unitPrice\":{\"units\":\"0\",\"nanos\":{}}}]}}]}"_ctv>(String(description), String(nanos));
    return text;
  };
  String billing = {};
  billing.assign("{\"skus\":["_ctv);
  bool first = true;
  for (const auto& [description, nanos] : {std::pair {"N2 Instance Core running in Americas", "40000000"}, std::pair {"N2 Instance Ram running in Americas", "4000000"},
                                           std::pair {"N2D AMD Instance Core running in Americas", "30000000"}, std::pair {"N2D AMD Instance Ram running in Americas", "3000000"},
                                           std::pair {"T2A Arm Instance Core running in Americas", "20000000"}, std::pair {"T2A Arm Instance Ram running in Americas", "2000000"},
                                           std::pair {"Network Internet Data Transfer Out from Americas to Americas", "120000000"}})
  {
    if (!first) billing.append(","_ctv);
    first = false;
    billing.append(sku(description, nanos));
  }
  billing.append("]}"_ctv);
  Vector<String> billingPages = {};
  billingPages.push_back(billing);

  MothershipProviderScopeTarget target = {};
  target.provider = MothershipClusterProvider::gcp;
  target.providerScope = "projects/p/zones/us-central1-a"_ctv;
  MothershipProviderOfferSurveyRequest request = {};
  request.country = "United States"_ctv;
  request.machineKindsMask = providerMachineKindMaskAll();
  Vector<MothershipProviderMachineOffer> offers = {};
  String failure = {};
  const bool built = mothershipBuildGcpOffers(target, request, machineTypes, billingPages, offers, failure);
  if (built == false) basics_log("gcp offers: %s\n", failure.c_str());
  auto offerNamed = [&](const String& type) -> const MothershipProviderMachineOffer * {
    const MothershipProviderMachineOffer *offer = nullptr;
    return mothershipLookupOfferByType(offers, type, MachineConfig::MachineKind::vm, offer) ? offer : nullptr;
  };
  const MothershipProviderMachineOffer *n2 = offerNamed("n2-standard-4"_ctv), *n2d = offerNamed("n2d-standard-4"_ctv), *t2a = offerNamed("t2a-standard-4"_ctv);
  suite.expect(built && offers.size() == 4 && offerNamed("n2-highcpu-4"_ctv), "pricing_gcp_survey_keeps_dominated_types_for_estimates");
  suite.expect(n2 && n2->hourlyMicrousd == 224'000 && n2d && n2d->hourlyMicrousd == 168'000, "pricing_gcp_families_do_not_share_prices");
  suite.expect(n2 && n2->architecture == MachineCpuArchitecture::x86_64 && t2a && t2a->architecture == MachineCpuArchitecture::aarch64,
               "pricing_gcp_offers_carry_architecture");

  // A Spot machine takes its cores and memory from the Preemptible SKUs, and
  // its disk and traffic from the On-Demand ones, which have no other price.
  auto pricedSku = [](const char *description, const char *usageType, const char *unit, const char *nanos) {
    String text = {};
    text.snprintf<"{\"description\":\"{}\",\"serviceRegions\":[\"us-central1\"],\"category\":{\"usageType\":\"{}\"},\"pricingInfo\":[{\"pricingExpression\":{\"usageUnit\":\"{}\",\"tieredRates\":[{\"unitPrice\":{\"units\":\"0\",\"nanos\":{}}}]}}]}"_ctv>(
        String(description), String(usageType), String(unit), String(nanos));
    return text;
  };
  billing.assign("{\"skus\":["_ctv);
  billing.append(pricedSku("N2 Instance Core running in Americas", "OnDemand", "h", "40000000"));
  billing.append(","_ctv);
  billing.append(pricedSku("N2 Instance Ram running in Americas", "OnDemand", "GiBy.h", "4000000"));
  billing.append(","_ctv);
  billing.append(pricedSku("Spot Preemptible N2 Instance Core running in Americas", "Preemptible", "h", "10000000"));
  billing.append(","_ctv);
  billing.append(pricedSku("Spot Preemptible N2 Instance Ram running in Americas", "Preemptible", "GiBy.h", "1000000"));
  billing.append(","_ctv);
  billing.append(pricedSku("Balanced PD Capacity", "OnDemand", "GiBy.mo", "100000000"));
  billing.append(","_ctv);
  billing.append(pricedSku("Network Internet Data Transfer Out from Americas to Americas", "OnDemand", "GiBy", "120000000"));
  billing.append("]}"_ctv);
  billingPages.clear();
  billingPages.push_back(billing);
  const bool builtHourly = mothershipBuildGcpOffers(target, request, machineTypes, billingPages, offers, failure);
  n2 = offerNamed("n2-standard-4"_ctv);
  const uint64_t hourlyMicrousd = n2 ? n2->hourlyMicrousd : 0, storageMicrousd = n2 ? n2->extraStorageMicrousdPerGBHour : 0;
  request.billingModel = ProviderMachineBillingModel::spot;
  const bool builtSpot = mothershipBuildGcpOffers(target, request, machineTypes, billingPages, offers, failure);
  n2 = offerNamed("n2-standard-4"_ctv);
  suite.expect(builtHourly && hourlyMicrousd == 224'000 && storageMicrousd > 0 && builtSpot && n2 && n2->hourlyMicrousd == 56'000 &&
                   n2->extraStorageMicrousdPerGBHour == storageMicrousd && n2->egressMicrousdPerGB == 120'000 &&
                   n2->priceCompleteness == MothershipProviderOfferPriceCompleteness::computeStorageNetwork,
               "pricing_gcp_spot_offers_price_on_demand_disk_and_traffic");
}

// The SKU names of Google's public list, with its free first GiB and falling tiers.
static void testGcpTrafficPrices(TestSuite& suite)
{
  Vector<String> machineTypes = {};
  machineTypes.push_back(R"({"items":[{"name":"n2-standard-4","guestCpus":4,"memoryMb":16384,"architecture":"X86_64"}]})"_ctv);
  Vector<MothershipProviderMachineOffer> offers = {};
  String failure = {};
  auto survey = [&](const char *region, const char *country, std::initializer_list<std::pair<const char *, const char *>> traffic) {
    String billing = {};
    billing.assign("{\"skus\":["_ctv);
    auto add = [&](const char *description, const char *nanos) {
      billing.snprintf_add<"{\"description\":\"{}\",\"serviceRegions\":[\"{}\"],\"category\":{\"usageType\":\"OnDemand\"},\"pricingInfo\":[{\"pricingExpression\":{\"tieredRates\":["_ctv>(
          String(description), String(region));
      billing.append("{\"unitPrice\":{\"units\":\"0\",\"nanos\":0}},"_ctv);
      billing.snprintf_add<"{\"unitPrice\":{\"units\":\"0\",\"nanos\":{}}},{\"unitPrice\":{\"units\":\"0\",\"nanos\":80000000}}]}}]},"_ctv>(String(nanos));
    };
    for (const auto& [description, nanos] : traffic) add(description, nanos);
    billing.snprintf_add<"{\"description\":\"N2 Instance Core running here\",\"serviceRegions\":[\"{}\"],\"category\":{\"usageType\":\"OnDemand\"},\"pricingInfo\":[{\"pricingExpression\":{\"tieredRates\":[{\"unitPrice\":{\"units\":\"0\",\"nanos\":40000000}}]}}]},"_ctv>(String(region));
    billing.snprintf_add<"{\"description\":\"N2 Instance Ram running here\",\"serviceRegions\":[\"{}\"],\"category\":{\"usageType\":\"OnDemand\"},\"pricingInfo\":[{\"pricingExpression\":{\"tieredRates\":[{\"unitPrice\":{\"units\":\"0\",\"nanos\":4000000}}]}}]}]}"_ctv>(String(region));
    Vector<String> billingPages = {};
    billingPages.push_back(billing);
    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::gcp;
    target.providerScope.snprintf<"projects/p/zones/{}-a"_ctv>(String(region));
    MothershipProviderOfferSurveyRequest request = {};
    request.country.assign(country);
    request.machineKindsMask = providerMachineKindMaskAll();
    return mothershipBuildGcpOffers(target, request, machineTypes, billingPages, offers, failure);
  };
  auto priced = [&](uint64_t microusd) { return offers.size() == 1 && offers[0].egressMicrousdPerGB == microusd; };
  suite.expect(survey("us-central1", "United States",
                      {{"Network Internet Data Transfer Out from Americas to China", "230000000"},
                       {"Network Internet Data Transfer Out from Americas to Americas", "120000000"},
                       {"Network Internet Data Transfer Out from Americas to South America", "190000000"}}) &&
                   priced(120'000),
               "pricing_gcp_traffic_costs_first_paid_tier_to_home_continent");
  suite.expect(survey("europe-west3", "Germany",
                      {{"Network Internet Data Transfer Out from Frankfurt to EMEA", "120000000"},
                       {"Network Internet Data Transfer Out from Frankfurt to Australia", "190000000"}}) &&
                   priced(120'000) &&
                   survey("australia-southeast1", "Australia",
                          {{"Network Internet Data Transfer Out from Sydney to Americas", "120000000"},
                           {"Network Internet Data Transfer Out from Sydney to Australia", "190000000"}}) &&
                   priced(190'000) &&
                   survey("asia-northeast1", "Japan",
                          {{"Network Internet Data Transfer Out from Tokyo to South Korea", "190000000"},
                           {"Network Internet Data Transfer Out from Tokyo to Apac(Excluding Korea and Indonesia)", "120000000"}}) &&
                   priced(120'000) &&
                   survey("asia-northeast3", "South Korea",
                          {{"Network Internet Data Transfer Out from Seoul to APAC", "120000000"},
                           {"Network Internet Data Transfer Out from Seoul to South Korea", "190000000"}}) &&
                   priced(190'000),
               "pricing_gcp_traffic_follows_the_region_home");
  suite.expect(survey("us-central1", "United States", {{"Network Internet Data Transfer Out from Americas to China", "230000000"}}) == false &&
                   offers.empty() && failure.equal("gcp pricing internet egress price missing"_ctv),
               "pricing_gcp_survey_refuses_missing_traffic_price");
}

static bool selectionVectorContainsType(
    const Vector<MothershipMachineOfferSelection>& selections,
    const String& providerMachineType,
    uint32_t expectedCount = 0)
{
  for (const MothershipMachineOfferSelection& selection : selections)
  {
    if (selection.providerMachineType.equals(providerMachineType))
    {
      return expectedCount == 0 || selection.count == expectedCount;
    }
  }

  return false;
}

static bool offerVectorContainsType(
    const Vector<MothershipProviderMachineOffer>& offers,
    const String& providerMachineType)
{
  for (const MothershipProviderMachineOffer& offer : offers)
  {
    if (offer.providerMachineType.equals(providerMachineType))
    {
      return true;
    }
  }

  return false;
}

static bool providerVectorContains(const Vector<MothershipClusterProvider>& providers, MothershipClusterProvider provider)
{
  for (MothershipClusterProvider candidate : providers)
  {
    if (candidate == provider)
    {
      return true;
    }
  }

  return false;
}

static bool stringVectorContains(const Vector<String>& strings, const String& value)
{
  for (const String& candidate : strings)
  {
    if (candidate.equals(value))
    {
      return true;
    }
  }

  return false;
}

static bool targetVectorContains(
    const Vector<MothershipProviderScopeTarget>& targets,
    MothershipClusterProvider provider,
    const String& providerScope,
    const String& providerCredentialName)
{
  for (const MothershipProviderScopeTarget& target : targets)
  {
    if (target.provider == provider && target.providerScope.equals(providerScope) && target.providerCredentialName.equals(providerCredentialName))
    {
      return true;
    }
  }

  return false;
}

static bool parseJSON(const char *jsonText, String& storage, simdjson::dom::element& doc, simdjson::dom::parser& parser)
{
  storage.assign(jsonText);
  storage.need(simdjson::SIMDJSON_PADDING);
  return parser.parse(storage.data(), storage.size()).get(doc) == simdjson::SUCCESS;
}

static void testMachinePurchaseStatus(TestSuite& suite)
{
  using Report = ListMachinePurchases;
  constexpr auto topic = MothershipTopic::listMachinePurchases;
  static_assert(uint16_t(topic) == 81);
  constexpr uint128_t cluster = 0x1234;
  Report report = {};
  report.clusterUUID = cluster;
  String frame = {};
  Message::constructSerialized(frame, report, topic);
  frame.append('x');
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(std::strcmp(prodigyMothershipTopicName(topic), "listMachinePurchases") == 0 &&
                   ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()) &&
                   !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal() + 1),
               "purchase_cli_exact_query");

  std::string output;
  auto refuses = [&](const char *name) {
    output = "stale";
    suite.expect(!Mothership::unitTestFormatMachinePurchases(report, cluster, output) && output.empty(), name);
  };
  report.generation = 19;
  refuses("purchase_cli_no_query_as_report");
  report.generation = 0;
  report.outcome = Report::unsupportedSize;
  refuses("purchase_cli_no_oversize_as_empty");
  report.outcome = Report::complete;
  refuses("purchase_cli_no_zero_generation");
  report.generation = 19;
  String id = {};
  id.assignItoh(cluster);
  const std::string header = std::string("listMachinePurchases cluster=") + id.c_str() + " generation=19 rows=";
  suite.expect(Mothership::unitTestFormatMachinePurchases(report, cluster, output) && output == header + "0\n",
               "purchase_cli_empty");
  const String token(std::string(64, 'a').c_str());
  const String other(std::string(64, 'b').c_str());
  auto row = [&](uint64_t operation, uint32_t instruction, uint32_t count, uint8_t reason) -> Report::Row& {
    auto& added = report.rows.emplace_back();
    added.operationID = operation;
    added.instruction = instruction;
    added.count = count;
    added.reason = reason;
    if (instruction != UINT32_MAX)
    {
      added.schema = "aws-worker"_ctv;
      added.region = "us-east-1"_ctv;
    }
    return added;
  };
  row(9, 0, 3, Report::pending);
  row(10, 0, 2, Report::notPurchased);
  {
    auto& held = row(11, 3, 2, Report::unresolvedPurchase);
    held.provider = "aws"_ctv;
    held.launchTokens.push_back(token);
  }
  {
    auto& partial = row(12, 1, 2, Report::partiallyConfirmed);
    partial.provider = "vultr"_ctv;
    partial.launchTokens.push_back(token);
    partial.launchTokens.push_back(other);
    partial.cloudIDs.push_back("cb676a46-66fd-4dfb-b839-443f2e6c0b60"_ctv);
  }
  row(13, UINT32_MAX, 4, Report::legacyReservation);
  row(14, UINT32_MAX, 0, Report::missingIntent);
  const std::string a(64, 'a'), b(64, 'b');
  suite.expect(Mothership::unitTestFormatMachinePurchases(report, cluster, output) &&
                   output == header + "6\n"
                       "operation=9 instruction=0 count=3 status=pending schema=aws-worker region=us-east-1\n"
                       "operation=10 instruction=0 count=2 status=held-no-recorded-request resolve=release|adopt|retry schema=aws-worker region=us-east-1\n"
                       "operation=11 instruction=3 count=2 status=held-outcome-unknown resolve=release|adopt|retry schema=aws-worker region=us-east-1 provider=aws launchTokens=" + a + "\n"
                       "operation=12 instruction=1 count=2 status=held-partially-confirmed resolve=adopt schema=aws-worker region=us-east-1 provider=vultr launchTokens=" + a + "," + b +
                       " cloudIDs=cb676a46-66fd-4dfb-b839-443f2e6c0b60\n"
                       "operation=13 count=4 status=legacy-outcome-unknown resolve=release\n"
                       "operation=14 status=intent-missing resolve=release\n",
               "purchase_cli_names_each_hold");
  String bytes;
  BitseryEngine::serialize(bytes, report);
  Report decoded = {};
  suite.expect(BitseryEngine::deserializeSafe(bytes, decoded) && prodigyMachinePurchaseReportValid(decoded, cluster) &&
                   decoded.rows.size() == 6 && decoded.rows[3].cloudIDs.size() == 1 && decoded.rows[3].launchTokens.size() == 2,
               "purchase_report_round_trips_identities");
  report.clusterUUID = cluster + 1;
  refuses("purchase_cli_no_foreign_cluster");
  report.clusterUUID = cluster;
  for (uint32_t version : {1u, 2u, 4u})
  {
    report.version = version;
    refuses("purchase_cli_no_unknown_version");
  }
  report.version = Report::currentVersion;
  report.rows[1].launchTokens.push_back(token);
  refuses("purchase_cli_not_purchased_has_no_request");
  report.rows[1].launchTokens.clear();
  report.rows[2].cloudIDs.push_back("i-0123456789abcdef0"_ctv);
  refuses("purchase_cli_confirmed_ids_are_partial");
  report.rows[2].cloudIDs.clear();
  report.rows[2].launchTokens.front() = "not-a-token"_ctv;
  refuses("purchase_cli_tokens_are_digests");
  report.rows[2].launchTokens.front() = token;
  row(10, 1, 1, Report::notPurchased);
  refuses("purchase_cli_no_duplicate_operation");
}

static void testMachinePurchaseResolutionCli(TestSuite& suite)
{
  using Request = ResolveMachinePurchase;
  static_assert(uint16_t(MothershipTopic::resolveMachinePurchase) == 83);
  Request request = {};
  const char *release[] = {"cluster", "42", "release"};
  const char *adopt[] = {"cluster", "42", "adopt", "i-0123456789abcdef0", "i-0fedcba9876543210"};
  const char *retry[] = {"cluster", "7", "retry"};
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(3, release, request) &&
                   request.operationID == 42 && request.action == Request::release && request.cloudIDs.empty() &&
                   !request.clusterUUID,
               "purchase_resolve_cli_release");
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(5, adopt, request) &&
                   request.action == Request::adopt && request.cloudIDs.size() == 2,
               "purchase_resolve_cli_adopt_ids");
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(3, retry, request) && request.action == Request::retry,
               "purchase_resolve_cli_retry");
  const char *abandon[] = {"cluster", "8", "abandon"};
  const char *abandonIDs[] = {"cluster", "8", "abandon", "i-1"};
  suite.expect(Mothership::unitTestParseMachinePurchaseResolution(3, abandon, request) &&
                   request.action == Request::abandon && request.cloudIDs.empty() &&
                   Mothership::unitTestParseMachinePurchaseResolution(4, abandonIDs, request) && request.cloudIDs.size() == 1,
               "purchase_resolve_cli_abandon");
  const char *adoptNone[] = {"cluster", "42", "adopt"};
  const char *releaseIDs[] = {"cluster", "42", "release", "i-1"};
  const char *duplicate[] = {"cluster", "42", "adopt", "i-1", "i-1"};
  const char *zero[] = {"cluster", "0", "release"};
  const char *signedID[] = {"cluster", "-4", "release"};
  const char *trailing[] = {"cluster", "4x", "release"};
  const char *unknown[] = {"cluster", "4", "forget"};
  for (auto [argc, argv, name] : {std::tuple{3, adoptNone, "purchase_resolve_cli_adopt_requires_ids"},
                                  std::tuple{4, releaseIDs, "purchase_resolve_cli_ids_only_for_adopt"},
                                  std::tuple{5, duplicate, "purchase_resolve_cli_unique_ids"},
                                  std::tuple{3, zero, "purchase_resolve_cli_operation_required"},
                                  std::tuple{3, signedID, "purchase_resolve_cli_unsigned_operation"},
                                  std::tuple{3, trailing, "purchase_resolve_cli_exact_operation"},
                                  std::tuple{3, unknown, "purchase_resolve_cli_known_action"}})
    suite.expect(!Mothership::unitTestParseMachinePurchaseResolution(argc, argv, request), name);

  // The Brain accepts only a well-formed request frame on topic 83.
  request = {};
  request.clusterUUID = 0x1234;
  request.operationID = 42;
  request.action = Request::adopt;
  request.cloudIDs.push_back("i-0123456789abcdef0"_ctv);
  String frame = {};
  Message::constructSerialized(frame, request, MothershipTopic::resolveMachinePurchase);
  auto *message = reinterpret_cast<Message *>(frame.data());
  suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
               "purchase_resolve_wire_accepts_request");
  request.success = true;
  frame.clear();
  Message::constructSerialized(frame, request, MothershipTopic::resolveMachinePurchase);
  message = reinterpret_cast<Message *>(frame.data());
  suite.expect(!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()),
               "purchase_resolve_wire_rejects_response_shape");
  Request response = request;
  response.success = false;
  response.failure = "refused"_ctv;
  request.success = false;
  suite.expect(prodigyResolveMachinePurchaseResponseValid(request, response), "purchase_resolve_response_failure_valid");
  response.operationID = 43;
  suite.expect(!prodigyResolveMachinePurchaseResponseValid(request, response), "purchase_resolve_response_same_operation");
}

static void testMachineGoneCli(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::confirmMachineGone) == 90);
  ConfirmMachineGone request = {};
  const char *ask[] = {"cluster", "0x51"};
  const char *confirm[] = {"cluster", "0x51", "3"};
  suite.expect(Mothership::unitTestParseMachineGone(2, ask, request) && request.machineUUID == 0x51 && request.remainingBrains == 0,
               "machine_gone_cli_asks_without_a_count");
  suite.expect(Mothership::unitTestParseMachineGone(3, confirm, request) && request.machineUUID == 0x51 && request.remainingBrains == 3,
               "machine_gone_cli_confirms_with_a_count");
  const char *zero[] = {"cluster", "0x51", "0"};
  const char *trailing[] = {"cluster", "0x51", "3x"};
  const char *decimal[] = {"cluster", "51", "3"};
  const char *extra[] = {"cluster", "0x51", "3", "4"};
  for (auto [argc, argv, name] : {std::tuple{3, zero, "machine_gone_cli_rejects_zero"},
                                  std::tuple{3, trailing, "machine_gone_cli_rejects_a_partial_count"},
                                  std::tuple{3, decimal, "machine_gone_cli_requires_the_exact_machine"},
                                  std::tuple{4, extra, "machine_gone_cli_rejects_extra_arguments"},
                                  std::tuple{1, ask, "machine_gone_cli_requires_a_machine"}})
    suite.expect(!Mothership::unitTestParseMachineGone(argc, argv, request), name);

  const auto accepts = [](ConfirmMachineGone payload) {
    String frame = {};
    Message::constructSerialized(frame, payload, MothershipTopic::confirmMachineGone);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
  };
  request = {};
  request.clusterUUID = 0x1234;
  request.machineUUID = 0x51;
  suite.expect(accepts(request) && operatorRoleForTopic(MothershipTopic::confirmMachineGone) == OperatorRole::none,
               "machine_gone_wire_accepts_a_request_from_mothership_only");
  ConfirmMachineGone response = request;
  response.success = true;
  suite.expect(!accepts(response) && !accepts({}) && prodigyConfirmMachineGoneResponseValid(request, response),
               "machine_gone_wire_rejects_a_reply_as_request");
  response.machineUUID = 0x52;
  suite.expect(!prodigyConfirmMachineGoneResponseValid(request, response), "machine_gone_response_names_the_same_machine");
}

static void testMachineRetirementCli(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::retireMachineType) == 99);
  for (const auto action : {RetireMachineTypeAction::drain, RetireMachineTypeAction::remove})
  {
    RetireMachineType step = {};
    step.clusterUUID = 1;
    step.schema.assign("small"_ctv);
    step.action = action;
    suite.expect(!prodigyRetireMachineTypeRequestValid(step), "retirement_step_requires_a_worker");
    step.machineUUID = 7;
    suite.expect(prodigyRetireMachineTypeRequestValid(step), "retirement_step_names_one_worker");
    step.action = RetireMachineTypeAction::begin;
    suite.expect(!prodigyRetireMachineTypeRequestValid(step), "retirement_begin_cannot_choose_a_worker");
  }
  using Action = RetireMachineTypeAction;
  char cluster[] = "cluster", schema[] = "small", check[] = "--check", cancel[] = "--cancel", wait[] = "--wait=5";
  char now[] = "--now", unsafe[] = "--accept-data-loss", zero[] = "--wait=0";
  char *args[] = {cluster, schema, check, wait};
  MothershipRetireOptions options = {};
  suite.expect(mothershipParseRetireOptions(4, args, options) && options.action == Action::check && options.waitSeconds == 5,
               "retire_parses_check_with_wait");
  for (char *arg : {now, unsafe, zero})
  {
    args[2] = arg;
    suite.expect(!mothershipParseRetireOptions(3, args, options), "retire_forbids_unsafe_options");
  }
  args[2] = cancel;
  suite.expect(!mothershipParseRetireOptions(4, args, options) && mothershipParseRetireOptions(3, args, options) &&
               options.action == Action::cancel, "retire_cancel_stands_alone");

  enum class Scenario { normal, changed, down, downOnce, refused, timeout, unconfirmed, recovering, recoveringAtRemoval, neverRecovers, neverEmpty,
                        resumed, resumedWithRoom, replanned, twoTypes };
  std::string calls;
  String failure = {};
  int64_t clock = 0;
  int told = 0;
  auto run = [&](Action action, Scenario scenario = Scenario::normal, uint32_t waitSeconds = 8) {
    calls.clear();
    failure.clear();
    clock = 0;
    told = 0;
    int step = 0, drains = 0, downs = 0, removals = 0;
    const bool resumed = scenario == Scenario::resumed || scenario == Scenario::resumedWithRoom;
    auto ask = [&](MothershipTopic topic, const auto& request, auto& response, String&) {
      response = request;
      response.success = true;
      using Request = std::decay_t<decltype(request)>;
      if constexpr (std::is_same_v<Request, RetireMachineType>)
      {
        if (topic != MothershipTopic::retireMachineType || !prodigyRetireMachineTypeRequestValid(request)) return false;
        if (request.action == Action::cancel)
        {
          calls += 'C';
          response.done = true;
        }
        else if (request.action == Action::check)
        {
          calls += 'P';
          response.waiting = resumed;
          response.plan.assign(resumed ? "unhealthy" : "plan");
          response.machineUUID = resumed ? 0 : 7;
        }
        else if (request.action == Action::begin)
        {
          calls += 'B';
          response.waiting = resumed;
          response.machineUUID = resumed ? 0 : 7;
        }
        else
        {
          calls += 'N';
          ++step;
          response.plan.assign(step > 1 ? "rest" : scenario == Scenario::replanned ? "other plan" : "plan");
          if (step == 1 && scenario != Scenario::resumedWithRoom)
          {
            auto& growth = response.growth.emplace_back();
            growth.clusterUUID = request.clusterUUID;
            growth.schema.assign("large"_ctv);
            growth.count = 3;
            if (scenario == Scenario::twoTypes)
            {
              auto& other = response.growth.emplace_back();
              other.clusterUUID = request.clusterUUID;
              other.schema.assign("medium"_ctv);
              other.count = 2;
            }
          }
          else if (step == 2 || scenario == Scenario::timeout)
          {
            response.waiting = true;
            response.plan.clear();
          }
          else if ((scenario == Scenario::recovering && (step == 4 || step == 5)) ||
                   (scenario == Scenario::neverRecovers && step >= 4))
          {
            response.waiting = true;
            response.plan.assign("unhealthy"_ctv);
          }
          else if ((scenario == Scenario::recovering && step < 8) || (scenario == Scenario::recoveringAtRemoval && step < 7) ||
                   (scenario == Scenario::downOnce && step < 6) || scenario == Scenario::down || step == 1) response.machineUUID = 7;
          else if (step == 3 || step == 4) response.machineUUID = step == 4 && scenario == Scenario::changed ? 8 : 7;
          else response.done = true;
        }
      }
      else if constexpr (std::is_same_v<Request, GrowMachines>)
      {
        const bool large = request.schema == "large"_ctv;
        if (topic != MothershipTopic::growMachines || request.count != (large ? 3 : 2) || (!large && !(request.schema == "medium"_ctv))) return false;
        calls += large ? 'G' : 'g';
        response.ordered = request.count;
        response.operationID = 1;
      }
      else
      {
        if (topic == MothershipTopic::drainMachines && request.action == ProdigyMachineLeaveAction::keep)
        {
          calls += 'K';
          response.machines[0].state = ProdigyMachineLeaveState::empty;
          return true;
        }
        if (topic != MothershipTopic::drainMachines || request.action != ProdigyMachineLeaveAction::drain ||
            request.machines.size() != 1 || request.machines[0].machineUUID != 7) return false;
        calls += 'D';
        if (scenario == Scenario::refused)
        {
          response.success = false;
          response.failure.assign("unsafe"_ctv);
          response.machines.clear();
        }
        else if (scenario == Scenario::down || (scenario == Scenario::downOnce && ++downs == 1)) response.machines[0].state = ProdigyMachineLeaveState::down;
        else if (++drains >= 2 && scenario != Scenario::neverEmpty) response.machines[0].state = ProdigyMachineLeaveState::empty;
      }
      return true;
    };
    auto membership = [&](const AddMachines& request, AddMachines& response, String& error) {
      response.hasTopology = true;
      if (request.removedMachines.empty())
      {
        calls += 'T';
        auto& machine = response.topology.machines.emplace_back();
        machine.uuid = 7;
        machine.rackUUID = 42;
        machine.cloud.schema.assign(schema);
        return true;
      }
      calls += 'R';
      if (scenario == Scenario::recoveringAtRemoval && ++removals == 1)
      {
        response.isProgress = true;
        response.failure.assign("unhealthy"_ctv);
        error = response.failure;
        return false;
      }
      if (scenario == Scenario::unconfirmed) response.topology.machines.emplace_back().uuid = 7;
      return request.clusterUUID == 1 && request.removedMachines.size() == 1 &&
             request.removedMachines[0].uuid == 7 && request.removedMachines[0].rackUUID == 42;
    };
    auto say = [&](const String& line) {
      if (line == "plan"_ctv) calls += 'p';
      if (line == "other plan"_ctv) calls += 'o';
      if (line == "rest"_ctv) calls += 'r';
      if (line == "unhealthy"_ctv) ++told;
    };
    return mothershipRetireMachineType(1, schema, {action, waitSeconds}, ask, membership, say,
                                       [&] { return clock; }, [&](int64_t ms) { clock += ms; }, failure);
  };
  suite.expect(run(Action::check) && calls == "Pp", "retire_check_only_prints_plan");
  suite.expect(run(Action::cancel) && calls == "C", "retire_cancel_does_not_require_a_viable_plan");
  suite.expect(run(Action::begin) && calls == "PpBNGNNDDTNRN" && clock == 6000,
               "retire_grows_waits_drains_rechecks_then_removes_only_named_worker");
  suite.expect(!run(Action::begin, Scenario::changed) && calls == "PpBNGNNDDTN", "retire_changed_plan_stops_removal");
  suite.expect(!run(Action::begin, Scenario::refused) && calls == "PpBNGNND", "retire_refusal_is_not_empty");
  suite.expect(!run(Action::begin, Scenario::unconfirmed) && calls == "PpBNGNNDDTNR", "retire_requires_confirmed_removal");
  suite.expect(!run(Action::begin, Scenario::timeout) && clock == 8000 && calls == "PpBNGNNN",
               "retire_wait_for_replacements_is_bounded");

  // A passing state between the drain and the removal is waited for. The
  // worker is then emptied again, because its lease may have ended.
  suite.expect(run(Action::begin, Scenario::recovering, 30) && calls == "PpBNGNNDDTNNNDTNRN" && told == 1 && failure.empty(),
               "retire_waits_after_the_drain");
  suite.expect(run(Action::begin, Scenario::recoveringAtRemoval, 30) && calls == "PpBNGNNDDTNRNDTNRN" && told == 1 && failure.empty(),
               "retire_waits_at_the_removal");
  const auto timedOut = [&] { return failure == "retirement timed out, repeat the command to resume or use --cancel to clear the mark"_ctv; };
  suite.expect(!run(Action::begin, Scenario::neverRecovers, 12) && clock == 12000 && told == 1 && calls.find('R') == std::string::npos &&
                   timedOut(), "retire_wait_after_the_drain_is_bounded");

  // A worker whose Neuron is away for a moment is asked again, and one that
  // stays down is never removed.
  suite.expect(run(Action::begin, Scenario::downOnce, 30) && calls == "PpBNGNNDNDDTNRN" && failure.empty(), "retire_waits_for_a_worker_that_is_down");
  suite.expect(!run(Action::begin, Scenario::down) && clock == 8000 && calls == "PpBNGNNDND" && timedOut(), "retire_down_is_not_empty");

  // A resumed command that only told what it waits for prints the plan before
  // the first step. Another plan than the one printed last is printed before
  // its order.
  suite.expect(run(Action::begin, Scenario::resumed) && calls == "PBNpGNNDDTNRN" && told == 1, "retire_resumed_command_prints_the_plan_before_an_order");
  suite.expect(run(Action::begin, Scenario::resumedWithRoom) && calls == "PBNpDDTNNDTNRN" && told == 1, "retire_resumed_command_prints_the_plan_before_a_drain");
  suite.expect(run(Action::begin, Scenario::replanned) && calls == "PpBNoGNNDDTNRN", "retire_prints_a_changed_plan_before_its_order");
  suite.expect(run(Action::begin, Scenario::twoTypes) && calls == "PpBNGgNNDDTNRN", "retire_orders_every_type_of_the_plan_before_it_plans_again");

  // At the time limit the worker is kept, by a request that is no drain step.
  suite.expect(!run(Action::begin, Scenario::neverEmpty) && calls == "PpBNGNNDDK" && timedOut(),
               "retire_keeps_the_worker_at_the_time_limit");
  ProdigyMachinesLeave question = {};
  question.clusterUUID = 1;
  question.machines.emplace_back().machineUUID = 7;
  for (const auto leave : {ProdigyMachineLeaveAction::drain, ProdigyMachineLeaveAction::keep})
  {
    question.action = leave;
    bool kept = false, drained = false;
    const bool sent = mothershipSendRetirementDrain("small"_ctv, question, [&](MothershipTopic topic, const auto& request) {
      if constexpr (std::is_same_v<std::decay_t<decltype(request)>, RetireMachineType>)
        drained = topic == MothershipTopic::retireMachineType && prodigyRetireMachineTypeRequestValid(request) &&
                  request.action == Action::drain && request.machineUUID == 7 && request.schema == "small"_ctv;
      else kept = topic == MothershipTopic::drainMachines && prodigyMachinesLeaveRequestValid(request) &&
                  request.action == ProdigyMachineLeaveAction::keep;
      return true;
    });
    suite.expect(sent && drained == (leave == ProdigyMachineLeaveAction::drain) && kept == !drained, "retire_sends_only_a_drain_as_a_retirement_step");
  }
}

static void testMachineGrowthCli(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::growMachines) == 97);
  GrowMachines request = {};
  const char *grow[] = {"cluster", "vbm-8c-132gb-v2", "7"};
  suite.expect(Mothership::unitTestParseMachineGrowth(3, grow, request) && request.schema == "vbm-8c-132gb-v2"_ctv && request.count == 7,
               "machine_growth_cli_reads_type_and_count");
  const char *zero[] = {"cluster", "worker", "0"};
  const char *trailing[] = {"cluster", "worker", "3x"};
  const char *relative[] = {"cluster", "worker", "+3"};
  const char *unnamed[] = {"cluster", "", "3"};
  const char *huge[] = {"cluster", "worker", "4294967296"};
  const std::string longName(GrowMachines::schemaLimit + 1, 'a');
  const char *tooLong[] = {"cluster", longName.c_str(), "3"};
  const char *extra[] = {"cluster", "worker", "3", "4"};
  for (auto [argc, argv, name] : {std::tuple{3, zero, "machine_growth_cli_rejects_zero"},
                                  std::tuple{3, trailing, "machine_growth_cli_rejects_a_partial_count"},
                                  std::tuple{3, relative, "machine_growth_cli_takes_an_absolute_count"},
                                  std::tuple{3, unnamed, "machine_growth_cli_requires_a_type"},
                                  std::tuple{3, huge, "machine_growth_cli_rejects_a_count_past_32_bits"},
                                  std::tuple{3, tooLong, "machine_growth_cli_rejects_a_type_the_wire_cannot_carry"},
                                  std::tuple{4, extra, "machine_growth_cli_rejects_extra_arguments"},
                                  std::tuple{2, grow, "machine_growth_cli_requires_a_count"}})
    suite.expect(!Mothership::unitTestParseMachineGrowth(argc, argv, request), name);

  const auto accepts = [](GrowMachines payload) {
    String frame = {};
    Message::constructSerialized(frame, payload, MothershipTopic::growMachines);
    auto *message = reinterpret_cast<Message *>(frame.data());
    return ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
  };
  request = {};
  request.clusterUUID = 0x1234;
  request.schema.assign(longName.data(), GrowMachines::schemaLimit);
  request.count = 5;
  suite.expect(accepts(request) && operatorRoleForTopic(MothershipTopic::growMachines) == OperatorRole::none,
               "machine_growth_wire_accepts_a_request_from_mothership_only");
  GrowMachines response = request;
  response.success = true;
  response.owned = 3;
  response.ordered = 2;
  response.budget = 7;
  response.operationID = 9;
  suite.expect(!accepts(response) && !accepts({}) && prodigyGrowMachinesResponseValid(request, response),
               "machine_growth_wire_rejects_a_reply_as_request");
  response.ordered = 1;
  suite.expect(!prodigyGrowMachinesResponseValid(request, response), "machine_growth_response_accounts_for_every_machine");
  response.ordered = 2;
  response.operationID = 0;
  suite.expect(!prodigyGrowMachinesResponseValid(request, response), "machine_growth_response_names_its_order");
  response.operationID = 9;
  response.count = 4;
  suite.expect(!prodigyGrowMachinesResponseValid(request, response), "machine_growth_response_answers_the_same_request");
  response = request;
  response.failure = "refused"_ctv;
  suite.expect(prodigyGrowMachinesResponseValid(request, response), "machine_growth_refusal_needs_no_order");
}

// A refused createCluster must leave every stored provider credential as it
// was.  Its inline override used to be written before the name check and
// before credential validation, replacing a credential other clusters use.
static bool runRefusedCreateCluster(const String& request, const std::string& logPath)
{
  const pid_t child = ::fork();
  if (child == 0)
  {
    const int log = ::open(logPath.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
    if (log >= 0)
    {
      ::dup2(log, STDOUT_FILENO);
      ::dup2(log, STDERR_FILENO);
    }
    std::string requestText(reinterpret_cast<const char *>(request.data()), request.size());
    char command[] = "createCluster";
    char *argv[] = {command, requestText.data(), nullptr};
    Mothership mothership;
    mothership.start(2, argv);
    std::fflush(nullptr);
    ::_exit(0);
  }
  int status = 0;
  return child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) != 0;
}

static void testCreateClusterRefusalKeepsStoredCredentials(TestSuite& suite)
{
  std::string scratchPath = prodigyTestScratchTemplate("prodigy-mothership-create-credential-XXXXXX");
  char *created = mkdtemp(scratchPath.data());
  suite.expect(created != nullptr, "create_refusal_mkdtemp_created");
  if (created == nullptr) return;
  ScopedEnvVar dbOverride("PRODIGY_MOTHERSHIP_TIDESDB_PATH", created);
  String failure = {};

  MothershipProviderCredential original = {};
  {
    MothershipProviderCredentialRegistry registry = MothershipProviderCredentialRegistry();
    MothershipProviderCredential credential = {};
    credential.name = "shared-vultr"_ctv;
    credential.provider = MothershipClusterProvider::vultr;
    credential.material = "original-material"_ctv;
    credential.scope = "ewr"_ctv;
    credential.allowPropagateToProdigy = true;
    suite.expect(registry.createCredential(credential, &original, &failure), "create_refusal_shared_credential_created");
  }
  {
    MothershipClusterRegistry registry = MothershipClusterRegistry();
    MothershipProdigyCluster taken = {};
    taken.name = "taken"_ctv;
    taken.deploymentMode = MothershipClusterDeploymentMode::local;
    taken.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/tmp/prodigy-taken.sock"_ctv});
    MothershipProdigyClusterMachineSchema schema = {};
    schema.schema = "local-dev"_ctv;
    schema.kind = MachineConfig::MachineKind::bareMetal;
    taken.machineSchemas.push_back(schema);
    taken.bgp.specified = true;
    taken.desiredEnvironment = ProdigyEnvironmentKind::dev;
    const bool seeded = registry.createCluster(taken, nullptr, &failure);
    if (!seeded) basics_log("detail create_refusal_taken_cluster: %s\n", failure.c_str());
    suite.expect(seeded, "create_refusal_taken_cluster_created");
  }

  auto credentialUnchanged = [&](void) -> bool {
    MothershipProviderCredentialRegistry registry = MothershipProviderCredentialRegistry();
    MothershipProviderCredential current = {};
    String readFailure = {};
    return registry.getCredential("shared-vultr"_ctv, current, &readFailure) &&
        current.material.equals(original.material) && current.updatedAtMs == original.updatedAtMs &&
        current.createdAtMs == original.createdAtMs;
  };
  auto logContains = [](const std::string& path, const char *needle) -> bool {
    std::string text = {};
    if (FILE *file = std::fopen(path.c_str(), "r"))
    {
      char buffer[4096];
      size_t n = 0;
      while ((n = std::fread(buffer, 1, sizeof(buffer), file)) > 0) text.append(buffer, n);
      std::fclose(file);
    }
    if (text.find(needle) == std::string::npos)
    {
      basics_log("detail create_refusal log %s: %s\n", path.c_str(), text.c_str());
      return false;
    }
    return true;
  };
  const char *schemas = R"("machineSchemas":[{"schema":"plan","kind":"vm","lifetime":"ondemand","budget":3,"providerMachineType":"vhp-8c-16gb-amd"}])";

  String takenName = {};
  takenName.append(R"({"name":"taken","deploymentMode":"remote","provider":"vultr","providerScope":"ewr","providerCredentialOverride":{"name":"shared-vultr","material":"replacement-material-longer"},)");
  takenName.append(schemas, std::strlen(schemas));
  takenName.append("}");
  const std::string takenLog = std::string(created) + "/taken.log";
  suite.expect(runRefusedCreateCluster(takenName, takenLog) && logContains(takenLog, "cluster already exists") && credentialUnchanged(),
               "create_cluster_with_a_taken_name_leaves_the_stored_credential_unchanged");

  String badDNS = {};
  badDNS.append(R"({"name":"fresh","deploymentMode":"remote","provider":"vultr","providerScope":"ewr","providerCredentialOverride":{"name":"shared-vultr","material":"replacement-material-longer"},"dnsProvider":"cloudflare","dnsProviderCredentialName":"missing-dns",)");
  badDNS.append(schemas, std::strlen(schemas));
  badDNS.append("}");
  const std::string badDNSLog = std::string(created) + "/bad-dns.log";
  MothershipProdigyCluster fresh = {};
  suite.expect(runRefusedCreateCluster(badDNS, badDNSLog) && logContains(badDNSLog, "dnsProviderCredentialName is not registered") &&
                   credentialUnchanged() &&
                   !MothershipClusterRegistry().getCluster("fresh"_ctv, fresh, &failure),
               "create_cluster_refused_by_validation_leaves_the_stored_credential_unchanged");

  std::filesystem::remove_all(created);
}

// Creation and its resume write the whole cluster record when their stand-up
// ends, so both hold the cluster's mutation lock for all of it.
static void testClusterStandUpHoldsMutationLock(TestSuite& suite)
{
  std::string scratchPath = prodigyTestScratchTemplate("prodigy-mothership-standup-lock-XXXXXX");
  char *created = mkdtemp(scratchPath.data());
  suite.expect(created != nullptr, "stand_up_lock_mkdtemp_created");
  if (created == nullptr) return;
  ScopedEnvVar dbOverride("PRODIGY_MOTHERSHIP_TIDESDB_PATH", created);
  String failure = {};

  // A leading zero byte is not printed, so a cluster UUID can be this short.
  const uint128_t clusterUUID = uint128_t(0x2026122501ull);
  {
    MothershipClusterRegistry registry = MothershipClusterRegistry();
    MothershipProdigyCluster cluster = {};
    cluster.clusterUUID = clusterUUID;
    cluster.name = "stand-up"_ctv;
    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    cluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/tmp/prodigy-stand-up.sock"_ctv});
    MothershipProdigyClusterMachineSchema schema = {};
    schema.schema = "local-dev"_ctv;
    schema.kind = MachineConfig::MachineKind::bareMetal;
    cluster.machineSchemas.push_back(schema);
    cluster.bgp.specified = true;
    cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
    suite.expect(registry.createCluster(cluster, nullptr, &failure), "stand_up_lock_cluster_created");
  }

  const std::string logPath = std::string(created) + "/resume.log";
  pid_t child = -1;
  int status = 0;
  bool waited = false;
  {
    MothershipClusterRegistry::ClusterMutationLock lock;
    suite.expect(MothershipClusterRegistry().lockClusterMutation(clusterUUID, lock, &failure), "stand_up_lock_held_by_another_command");
    child = ::fork();
    if (child == 0)
    {
      ::close(lock.fd);
      const int log = ::open(logPath.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
      if (log >= 0)
      {
        ::dup2(log, STDOUT_FILENO);
        ::dup2(log, STDERR_FILENO);
      }
      char command[] = "resumeClusterCreation";
      char identity[] = "0x2026122501";
      char seed[] = "11111111-2222-4333-8444-555555555555";
      char *argv[] = {command, identity, seed, nullptr};
      Mothership mothership;
      mothership.start(3, argv);
      std::fflush(nullptr);
      ::_exit(0);
    }
    ::usleep(1'500'000);
    waited = child > 0 && ::waitpid(child, &status, WNOHANG) == 0;
  }
  suite.expect(waited, "resume_cluster_creation_waits_for_the_cluster_mutation_lock");
  if (waited)
  {
    std::ostringstream log;
    const bool exited = ::waitpid(child, &status, 0) == child;
    log << std::ifstream(logPath).rdbuf();
    suite.expect(exited && WIFEXITED(status) && WEXITSTATUS(status) != 0 &&
                     log.str().find("not an eligible incomplete Vultr creation") != std::string::npos,
                 "resume_cluster_creation_judges_the_record_once_it_holds_the_lock");
  }

  // createCluster's stand-up reaches a provider or a host, so only its order
  // is checked here.
  std::ostringstream text;
  text << std::ifstream(std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() / "mothership" / "mothership.cpp").rdbuf();
  const std::string source = text.str();
  const size_t stored = source.find("clusterRegistry.createCluster(request, &stored, &failure");
  const size_t locked = source.find("lockClusterForMutation(stored, failure)", stored);
  const size_t standUp = source.find("mothershipStandUpCluster(stored, ", stored);
  suite.expect(stored != std::string::npos && locked != std::string::npos && standUp != std::string::npos && locked < standUp,
               "create_cluster_locks_the_new_cluster_before_its_stand_up");

  // A resumed Vultr seed is reached only through a provider and SSH, so what
  // binds it is checked here too: every provider-created seed is looked up by
  // the ID the operator named, and its server is checked before the install.
  const size_t bound = source.find("if (mothershipVultrSeedResumeIsProviderRecovery(cluster)) hooks.requireRecoverySeedID(String(argv[1]));");
  suite.expect(bound != std::string::npos && source.find("mothershipStandUpCluster(cluster, &credential, hooks, &timing, &failure, dns, true)", bound) != std::string::npos,
               "resume_cluster_creation_binds_a_created_seed_and_never_destroys_it");
  const size_t guarded = source.find("if (!recoveryExpectedSeedID.empty()) prodigyRequireFreshRemoteBootstrapGuest(plan);");
  suite.expect(source.find("seedMachine.cloud.cloudID != recoveryExpectedSeedID") < guarded && guarded != std::string::npos &&
                   source.find("prodigyExecutePreparedRemoteBootstrapPlanBlocking(prepared, failure)", guarded) != std::string::npos,
               "resume_cluster_creation_checks_the_seed_server_before_its_install");

  std::filesystem::remove_all(created);
}

// Budgets and prices past the uint64 microusd range must be rejected, not
// wrapped into small values, and a storage request bigger than the biggest
// priced tier must never be priced as that tier.
// createCluster decides from this list, before it opens a provider, which
// clusters it can buy.
static void testPurchaseRetryListMatchesProviders(TestSuite& suite)
{
  suite.expect(mothershipProviderRetriesPurchases(MothershipClusterProvider::aws) == AwsBrainIaaS().supportsDurableProvisioningRetryIdentity() &&
                   mothershipProviderRetriesPurchases(MothershipClusterProvider::gcp) == GcpBrainIaaS().supportsDurableProvisioningRetryIdentity() &&
                   mothershipProviderRetriesPurchases(MothershipClusterProvider::azure) == AzureBrainIaaS().supportsDurableProvisioningRetryIdentity() &&
                   mothershipProviderRetriesPurchases(MothershipClusterProvider::vultr) == VultrBrainIaaS().supportsDurableProvisioningRetryIdentity(),
               "purchase_retry_list_matches_providers");
}

static void testPricingBounds(TestSuite& suite)
{
  auto parseUSD = [](const char *json, uint64_t& microusd) -> bool {
    String storage = {};
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    if (parseJSON(json, storage, doc, parser) == false) return false;
    String failure = {};
    return mothershipParseUnsignedDecimalUSDToMicrousd(doc["v"], microusd, &failure);
  };
  auto parseGB = [](const char *json, uint64_t& mb) -> bool {
    String storage = {};
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    if (parseJSON(json, storage, doc, parser) == false) return false;
    String failure = {};
    return mothershipParseUnsignedDecimalGBToMB(doc["v"], mb, &failure);
  };

  uint64_t value = 0;
  suite.expect(parseUSD("{\"v\": 12.5}", value) && value == 12'500'000, "pricing_budget_parses_ordinary_value");
  suite.expect(parseUSD("{\"v\": 9000000000000}", value) && value == 9'000'000'000'000'000'000ull, "pricing_budget_parses_largest_representable_value");
  suite.expect(parseUSD("{\"v\": 1e300}", value) == false, "pricing_budget_rejects_value_past_uint64_range");
  suite.expect(parseUSD("{\"v\": 20000000000000}", value) == false, "pricing_budget_rejects_value_past_llround_range");
  suite.expect(parseGB("{\"v\": 1e300}", value) == false, "pricing_gb_rejects_value_past_uint64_range");
  suite.expect(mothershipParseDecimalPriceMicrousd("1e300"_ctv, value) == false, "pricing_decimal_price_rejects_value_past_uint64_range");
  suite.expect(mothershipParseDoubleMicrousd(1e300, value) == false, "pricing_double_price_rejects_value_past_uint64_range");

  MothershipProviderMachineOffer offer = {};
  offer.providerMachineType = "tiered"_ctv;
  offer.kind = MachineConfig::MachineKind::vm;
  offer.hourlyMicrousd = 10'000;
  offer.nStorageMBDefault = 100 * 1024;
  offer.priceCompleteness = MothershipProviderOfferPriceCompleteness::computeStorageNetwork;
  offer.storageTiers.push_back(MothershipStoragePricingTier {100, 1'000});
  offer.storageTiers.push_back(MothershipStoragePricingTier {500, 4'000});
  Vector<MothershipProviderMachineOffer> offers = {};
  offers.push_back(offer);

  Vector<MothershipMachineOfferSelection> selections = {};
  MothershipMachineOfferSelection selection = {};
  selection.providerMachineType = "tiered"_ctv;
  selection.kind = MachineConfig::MachineKind::vm;
  selection.count = 1;
  selection.storageMB = 400 * 1024;
  selections.push_back(selection);
  MothershipClusterCostBreakdown breakdown = {};
  String failure = {};
  suite.expect(mothershipComputeClusterCostBreakdown(selections, offers, 0, 0, breakdown, &failure) &&
                   breakdown.storageHourlyMicrousd == 3'000,
               "pricing_storage_request_within_tiers_priced_at_fitting_tier");

  selections[0].storageMB = 2'000 * 1024;
  breakdown = {};
  failure.clear();
  suite.expect(mothershipComputeClusterCostBreakdown(selections, offers, 0, 0, breakdown, &failure) == false,
               "pricing_storage_request_past_largest_tier_is_not_priced_as_largest_tier");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"list-machine-purchases"}) == false) return 2;
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "list-machine-purchases") == 0)
  {
    TestSuite suite = {};
    testMachinePurchaseStatus(suite);
    testMachinePurchaseResolutionCli(suite);
    testMachineGoneCli(suite);
    testMachineGrowthCli(suite);
    testMachineRetirementCli(suite);
    basics_log("SUMMARY: failed=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};

  testGcpPricingHttp(suite);
  testPricingArchitecture(suite);
  testAwsAttributeTexts(suite);
  testAwsRegionCountries(suite);
  testGcpRegionCountries(suite);
  testAzureRegionCountries(suite);
  testAzureDiskTierPrices(suite);
  testGcpOffers(suite);
  testGcpTrafficPrices(suite);
  testMachinePurchaseStatus(suite);
  testMachinePurchaseResolutionCli(suite);
  testMachineGoneCli(suite);
  testMachineGrowthCli(suite);
  testMachineRetirementCli(suite);
  testPricingBounds(suite);
  testPurchaseRetryListMatchesProviders(suite);
  testCreateClusterRefusalKeepsStoredCredentials(suite);
  testClusterStandUpHoldsMutationLock(suite);

  {
    ProviderMachineOfferSurveyRequest request = {};
    request.country = "united states"_ctv;
    request.machineKindsMask = providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal);
    request.minNICSpeedGbps = 10;

    ProviderMachineOffer bareMetal = makeProviderOffer("bm.large"_ctv, MachineConfig::MachineKind::bareMetal, 1.0);
    ProviderMachineOffer vm = makeProviderOffer("vm.large"_ctv, MachineConfig::MachineKind::vm, 0.5);
    ProviderMachineOffer slowBareMetal = bareMetal;
    slowBareMetal.providerMachineType = "bm.slow"_ctv;
    slowBareMetal.nicSpeedMbps = 1000;

    suite.expect(providerMachineOfferMatchesSurveyRequest(bareMetal, request), "provider_offer_request_accepts_bare_metal");
    suite.expect(providerMachineOfferMatchesSurveyRequest(vm, request) == false, "provider_offer_request_rejects_vm_when_bare_metal_requested");
    suite.expect(providerMachineOfferMatchesSurveyRequest(slowBareMetal, request) == false, "provider_offer_request_rejects_insufficient_nic_speed_gbps");
  }

  {
    bool providesHostPublic4 = false;
    bool providesHostPublic6 = false;
    String failure = {};

    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::aws,
            "us-east-1"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_aws_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_aws_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_aws_public6");

    providesHostPublic4 = false;
    providesHostPublic6 = false;
    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::gcp,
            "projects/my-gcp-project/zones/us-central1-a"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_gcp_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_gcp_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_gcp_public6");

    providesHostPublic4 = false;
    providesHostPublic6 = false;
    suite.expect(
        mothershipResolveScopeHostPublicCapabilities(
            MothershipClusterProvider::azure,
            "sub123/resourcegroup123/eastus"_ctv,
            providesHostPublic4,
            providesHostPublic6,
            &failure),
        "pricing_host_public_capability_azure_scope");
    suite.expect(providesHostPublic4, "pricing_host_public_capability_azure_public4");
    suite.expect(providesHostPublic6, "pricing_host_public_capability_azure_public6");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"filesystemMB\":512,\"storageMB\":0,\"rootFilesystemReadOnly\":true,\"allowNestedNamespaces\":true,\"runAsID\":65534}", json, doc, parser), "pricing_application_config_gb_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_accepts_mb_or_gb");
    suite.expect(failure.size() == 0, "pricing_application_config_accepts_mb_or_gb_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::isolated, "pricing_application_config_defaults_to_isolated_cpu_mode");
    suite.expect(config.nLogicalCores == 2u, "pricing_application_config_integer_cpu_sets_isolated_core_count");
    suite.expect(config.sharedCPUMillis == 0u, "pricing_application_config_integer_cpu_clears_shared_millis");
    suite.expect(config.memoryMB == 2u * 1024u, "pricing_application_config_memory_gb_to_mb");
    suite.expect(config.filesystemMB == 512u, "pricing_application_config_filesystem_mb_preserved");
    suite.expect(config.storageMB == 0, "pricing_application_config_accepts_zero_storage");
    suite.expect(config.rootFilesystemReadOnly, "pricing_application_config_read_only_root");
    suite.expect(config.allowNestedNamespaces, "pricing_application_config_allow_nested_namespaces");
    suite.expect(config.runAsID == 65'534, "pricing_application_config_run_as_id");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryMB\":512,\"memoryGB\":1}", json, doc, parser), "pricing_application_config_mixed_units_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_mb_and_gb_together");
    suite.expect(failure.size() > 0, "pricing_application_config_rejects_mb_and_gb_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":1.5,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_fractional_cpu_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_fractional_cpu_accepts_number");
    suite.expect(failure.size() == 0, "pricing_application_config_fractional_cpu_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::shared, "pricing_application_config_fractional_cpu_shared_mode");
    suite.expect(config.sharedCPUMillis == 1500u, "pricing_application_config_fractional_cpu_millis");
    suite.expect(config.nLogicalCores == 2u, "pricing_application_config_fractional_cpu_core_hint");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":128,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_large_integer_cpu_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_large_integer_cpu_accepts_number");
    suite.expect(failure.size() == 0, "pricing_application_config_large_integer_cpu_no_failure");
    suite.expect(config.cpuMode == ApplicationCPUMode::isolated, "pricing_application_config_large_integer_cpu_isolated_mode");
    suite.expect(config.nLogicalCores == 128u, "pricing_application_config_large_integer_cpu_core_count");
    suite.expect(config.sharedCPUMillis == 0u, "pricing_application_config_large_integer_cpu_clears_shared_millis");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"type\":\"stateless\",\"nLogicalCores\":2,\"memoryGB\":2}", json, doc, parser), "pricing_application_config_rejects_type_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_type");
    suite.expect(failure.equals("applications[].config.type is not recognized"_ctv), "pricing_application_config_rejects_type_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"minGPUs\":1,\"gpuMemoryGB\":24,\"nicSpeedGbps\":10}", json, doc, parser), "pricing_application_config_flat_machine_fields_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure), "pricing_application_config_accepts_flat_machine_fields");
    suite.expect(failure.size() == 0, "pricing_application_config_accepts_flat_machine_fields_no_failure");
    suite.expect(config.minGPUs == 1, "pricing_application_config_sets_min_gpus");
    suite.expect(config.gpuMemoryGB == 24, "pricing_application_config_sets_gpu_memory_gb");
    suite.expect(config.nicSpeedGbps == 10, "pricing_application_config_sets_nic_speed_gbps");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"maxPids\":4096}", json, doc, parser), "pricing_application_config_rejects_max_pids_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_max_pids");
    suite.expect(failure.equals("applications[].config.maxPids is not recognized"_ctv), "pricing_application_config_rejects_max_pids_as_unknown");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"isolatedChildMemoryMB\":64,\"isolatedChildCgroups\":2}", json, doc, parser), "pricing_application_config_isolated_child_cgroups_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) &&
                     config.isolatedChildCgroups == 2 && config.isolatedChildMemoryMB == 64,
                 "pricing_application_config_accepts_isolated_child_cgroups");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"isolatedChildMemoryMB\":64}", json, doc, parser), "pricing_application_config_isolated_child_memory_without_cgroups_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false,
                 "pricing_application_config_rejects_isolated_child_memory_without_cgroups");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"machineResourceCriteria\":{\"minInternetDownloadMbps\":500}}", json, doc, parser), "pricing_application_config_rejects_internet_criteria_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_nested_machine_resource_criteria");
    suite.expect(failure.equals("applications[].config.machineResourceCriteria removed; place minGPUs, gpuMemoryGB, and nicSpeedGbps directly on applications[].config"_ctv), "pricing_application_config_rejects_nested_machine_resource_criteria_reason");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"minInternetDownloadMbps\":500}", json, doc, parser), "pricing_application_config_rejects_internet_criteria_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false, "pricing_application_config_rejects_internet_criteria");
    suite.expect(failure.equals("applications[].config.minInternetDownloadMbps is not supported for planning"_ctv), "pricing_application_config_rejects_internet_criteria_reason");
  }

  // Provider price lists do not say which ISA features a type has.
  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("{\"architecture\":\"x86_64\",\"nLogicalCores\":2,\"memoryGB\":2,\"requiredIsaFeatures\":[\"avx2\"]}", json, doc, parser), "pricing_application_config_rejects_isa_features_json");

    ApplicationConfig config = {};
    String failure = {};
    suite.expect(mothershipParsePricingPlanningApplicationConfigJSON(doc, config, &failure) == false &&
                     failure.equals("applications[].config.requiredIsaFeatures is not supported for planning"_ctv),
                 "pricing_application_config_rejects_isa_features");
  }

  {
    ProviderMachineOffer offer = makeProviderOffer("bm.tight"_ctv, MachineConfig::MachineKind::bareMetal, 1.0);
    offer.nLogicalCores = 4;
    offer.nMemoryMB = 16'384;
    offer.nStorageMB = 102'400;

    uint32_t usableLogicalCores = 0;
    uint32_t usableMemoryMB = 0;
    uint32_t usableStorageMB = 0;
    suite.expect(
        providerMachineOfferResolveUsableResources(offer, usableLogicalCores, usableMemoryMB, usableStorageMB),
        "provider_offer_resolve_usable_resources");
    suite.expect(usableLogicalCores == 2, "provider_offer_resolve_usable_resources_cores");
    suite.expect(usableMemoryMB == 12'288, "provider_offer_resolve_usable_resources_memory");
    suite.expect(usableStorageMB == 98'304, "provider_offer_resolve_usable_resources_storage");

    ProviderMachineOfferSurveyRequest request = {};
    request.country = "United States"_ctv;
    request.minLogicalCores = 3;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_core_count_without_usable_headroom");
    request.minLogicalCores = 2;
    request.minMemoryMB = 13'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_memory_without_usable_headroom");
    request.minMemoryMB = 12'000;
    request.minStorageMB = 99'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request) == false, "provider_offer_request_rejects_raw_storage_without_usable_headroom");
    request.minStorageMB = 98'000;
    suite.expect(providerMachineOfferMatchesSurveyRequest(offer, request), "provider_offer_request_accepts_usable_capacity_floor");
  }

  {
    ProviderMachineOffer bareMetal = makeProviderOffer("bm.xlarge"_ctv, MachineConfig::MachineKind::bareMetal, 2.0);
    MachineConfig config = {};
    suite.expect(providerMachineOfferBuildMachineConfig(bareMetal, config), "provider_offer_build_machine_config");
    suite.expect(config.kind == MachineConfig::MachineKind::bareMetal, "provider_offer_build_machine_config_preserves_kind");
    suite.expect(config.slug.equals("bm.xlarge"_ctv), "provider_offer_build_machine_config_preserves_slug");
  }

  {
    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer smallStorage = makeSurveyedOffer("small.storage"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    smallStorage.nStorageMBDefault = 20u * 1024u;
    smallStorage.extraStorageMicrousdPerGBHour = 50'000;
    offers.push_back(smallStorage);

    MothershipProviderMachineOffer largeStorage = makeSurveyedOffer("large.storage"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    largeStorage.nStorageMBDefault = 100u * 1024u;
    largeStorage.extraStorageMicrousdPerGBHour = 80'000;
    offers.push_back(largeStorage);

    mothershipPruneDominatedOffers(offers);
    suite.expect(offers.size() == 2, "pricing_dominance_keeps_larger_default_storage_offer");
    suite.expect(offerVectorContainsType(offers, "small.storage"_ctv), "pricing_dominance_keeps_small_storage_offer");
    suite.expect(offerVectorContainsType(offers, "large.storage"_ctv), "pricing_dominance_keeps_large_storage_offer");
  }

  {
    uint32_t usableLogicalCores = 0;
    uint32_t usableMemoryMB = 0;
    uint32_t usableStorageMB = 0;
    suite.expect(
        providerMachineOfferResolveUsableResourcesFromTotals(4, 16'384, 102'400, usableLogicalCores, usableMemoryMB, usableStorageMB),
        "provider_offer_resolve_usable_resources_from_totals");
    suite.expect(usableLogicalCores == 2, "provider_offer_resolve_usable_resources_from_totals_cores");
    suite.expect(usableMemoryMB == 12'288, "provider_offer_resolve_usable_resources_from_totals_memory");
    suite.expect(usableStorageMB == 98'304, "provider_offer_resolve_usable_resources_from_totals_storage");
  }

  {
    MothershipMachineOfferSelection selection = {};
    selection.providerMachineType = "bm-explicit"_ctv;
    selection.kind = MachineConfig::MachineKind::bareMetal;
    selection.count = 3;
    selection.storageMB = 524'288;

    String encoded = {};
    BitseryEngine::serialize(encoded, selection);
    MothershipMachineOfferSelection decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_selection_roundtrip_deserializes");
    suite.expect(decoded.providerMachineType.equals(selection.providerMachineType), "pricing_selection_roundtrip_type");
    suite.expect(decoded.kind == MachineConfig::MachineKind::bareMetal, "pricing_selection_roundtrip_kind");
    suite.expect(decoded.count == 3, "pricing_selection_roundtrip_count");
    suite.expect(decoded.storageMB == 524'288, "pricing_selection_roundtrip_storage");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[{\"providerMachineType\":\"bm-explicit\",\"kind\":\"bareMetal\",\"count\":3,\"storageGB\":512}]", json, doc, parser), "pricing_machine_selection_storage_gb_json");

    Vector<MothershipMachineOfferSelection> selections = {};
    String failure = {};
    suite.expect(mothershipParsePricingMachineSelectionsJSON(doc, selections, &failure), "pricing_machine_selection_accepts_storage_gb");
    suite.expect(failure.size() == 0, "pricing_machine_selection_accepts_storage_gb_no_failure");
    suite.expect(selections.size() == 1, "pricing_machine_selection_accepts_storage_gb_count");
    suite.expect(selections[0].storageMB == 512u * 1024u, "pricing_machine_selection_storage_gb_to_mb");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[{\"providerMachineType\":\"bm-explicit\",\"kind\":\"bareMetal\",\"count\":3,\"isBrain\":true,\"storageGB\":512}]", json, doc, parser), "pricing_machine_selection_rejects_is_brain_json");

    Vector<MothershipMachineOfferSelection> selections = {};
    String failure = {};
    suite.expect(mothershipParsePricingMachineSelectionsJSON(doc, selections, &failure) == false, "pricing_machine_selection_rejects_is_brain");
    suite.expect(failure.equals("machines[].isBrain is not recognized"_ctv), "pricing_machine_selection_rejects_is_brain_reason");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.minMachines = 3;
    request.machineKindsMask = providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal);

    String encoded = {};
    BitseryEngine::serialize(encoded, request);
    MothershipClusterRecommendationRequest decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_request_roundtrip_deserializes");
    suite.expect(decoded.machineKindsMask == providerMachineKindMaskBit(MachineConfig::MachineKind::bareMetal), "pricing_recommendation_request_roundtrip_machine_kind_mask");
    suite.expect(decoded.minMachines == 3, "pricing_recommendation_request_roundtrip_min_machines");
  }

  {
    MothershipClusterRecommendation recommendation = {};
    recommendation.found = true;
    recommendation.withinBudget = true;
    recommendation.country = "United States"_ctv;
    recommendation.totalMachines = 3;
    recommendation.hourlyMicrousd = 4'000'000;

    MothershipMachineOfferSelection cpuSelection = {};
    cpuSelection.providerMachineType = "cpu.large"_ctv;
    cpuSelection.kind = MachineConfig::MachineKind::vm;
    cpuSelection.count = 2;
    cpuSelection.storageMB = 102'400;
    recommendation.machineSelections.push_back(cpuSelection);

    MothershipMachineOfferSelection gpuSelection = {};
    gpuSelection.providerMachineType = "gpu.large"_ctv;
    gpuSelection.kind = MachineConfig::MachineKind::vm;
    gpuSelection.count = 1;
    gpuSelection.storageMB = 204'800;
    recommendation.machineSelections.push_back(gpuSelection);

    String encoded = {};
    BitseryEngine::serialize(encoded, recommendation);
    MothershipClusterRecommendation decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_roundtrip_deserializes");
    suite.expect(decoded.machineSelections.size() == 2, "pricing_recommendation_roundtrip_selection_count");
    suite.expect(decoded.totalMachines == 3, "pricing_recommendation_roundtrip_total_machines");
    suite.expect(decoded.machineSelections[0].providerMachineType.equals("cpu.large"_ctv), "pricing_recommendation_roundtrip_first_selection_type");
    suite.expect(decoded.machineSelections[1].providerMachineType.equals("gpu.large"_ctv), "pricing_recommendation_roundtrip_second_selection_type");
  }

  {
    MothershipClusterCostEstimateRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.ingressMBPerHour = 1024;
    request.egressMBPerHour = 2048;

    MothershipMachineOfferSelection selection = {};
    selection.providerMachineType = "priced.large"_ctv;
    selection.kind = MachineConfig::MachineKind::vm;
    selection.count = 1;
    selection.storageMB = 30u * 1024u;
    request.machines.push_back(selection);

    Vector<MothershipProviderMachineOffer> offers = {};
    MothershipProviderMachineOffer offer = makeSurveyedOffer("priced.large"_ctv, MachineConfig::MachineKind::vm, 1'000'000);
    offer.nStorageMBDefault = 20u * 1024u;
    offer.extraStorageMicrousdPerGBHour = 100'000;
    offer.ingressMicrousdPerGB = 200'000;
    offer.egressMicrousdPerGB = 300'000;
    offers.push_back(offer);

    MothershipClusterHourlyEstimate estimate = {};
    suite.expect(
        mothershipEstimateClusterHourlyCost(request, offers, estimate),
        "pricing_estimate_includes_storage_and_network_breakdown");
    suite.expect(estimate.fits, "pricing_estimate_includes_storage_and_network_breakdown_fits");
    suite.expect(estimate.computeHourlyMicrousd == 1'000'000, "pricing_estimate_compute_breakdown");
    suite.expect(estimate.storageHourlyMicrousd == 1'000'000, "pricing_estimate_storage_breakdown");
    suite.expect(estimate.ingressHourlyMicrousd == 200'000, "pricing_estimate_ingress_breakdown");
    suite.expect(estimate.egressHourlyMicrousd == 600'000, "pricing_estimate_egress_breakdown");
    suite.expect(estimate.hourlyMicrousd == 2'800'000, "pricing_estimate_total_breakdown");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 1;
    request.ingressMBPerHour = 1536;
    request.egressMBPerHour = 2560;

    String encoded = {};
    BitseryEngine::serialize(encoded, request);
    MothershipClusterRecommendationRequest decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_recommendation_request_roundtrip_ingress_egress_deserializes");
    suite.expect(decoded.ingressMBPerHour == 1536, "pricing_recommendation_request_roundtrip_ingress");
    suite.expect(decoded.egressMBPerHour == 2560, "pricing_recommendation_request_roundtrip_egress");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 2;

    MothershipPlanningApplication frontend = {};
    frontend.name = "frontend"_ctv;
    frontend.instances = 1;
    frontend.config.type = ApplicationType::stateless;
    frontend.config.nLogicalCores = 1;
    frontend.config.memoryMB = 1024;
    frontend.config.filesystemMB = 512;
    frontend.config.storageMB = 1024;
    frontend.config.cpuMode = ApplicationCPUMode::shared;
    frontend.config.sharedCPUMillis = 1000;
    request.applications.push_back(frontend);

    MothershipPlanningApplication inference = {};
    inference.name = "inference"_ctv;
    inference.instances = 1;
    inference.config.type = ApplicationType::stateless;
    inference.config.nLogicalCores = 2;
    inference.config.memoryMB = 4096;
    inference.config.filesystemMB = 1024;
    inference.config.storageMB = 4096;
    inference.config.cpuMode = ApplicationCPUMode::shared;
    inference.config.sharedCPUMillis = 2000;
    inference.config.minGPUs = 1;
    inference.config.gpuMemoryGB = 24;
    request.applications.push_back(inference);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer cpuOffer = {};
    cpuOffer.provider = MothershipClusterProvider::aws;
    cpuOffer.providerScope = "us-east-1"_ctv;
    cpuOffer.country = "United States"_ctv;
    cpuOffer.region = "us-east-1"_ctv;
    cpuOffer.zone = "us-east-1a"_ctv;
    cpuOffer.providerMachineType = "cpu.large"_ctv;
    cpuOffer.billingModel = ProviderMachineBillingModel::hourly;
    cpuOffer.kind = MachineConfig::MachineKind::vm;
    cpuOffer.nLogicalCores = 8;
    cpuOffer.nMemoryMB = 32u * 1024u;
    cpuOffer.nStorageMBDefault = 100u * 1024u;
    cpuOffer.nicSpeedMbps = 25'000;
    cpuOffer.providesHostPublic4 = true;
    cpuOffer.hourlyMicrousd = 1'000'000;
    offers.push_back(cpuOffer);

    MothershipProviderMachineOffer gpuOffer = cpuOffer;
    gpuOffer.providerMachineType = "gpu.large"_ctv;
    gpuOffer.gpuCount = 1;
    gpuOffer.gpuMemoryMBPerDevice = 24u * 1024u;
    gpuOffer.hourlyMicrousd = 3'000'000;
    offers.push_back(gpuOffer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_accepts_generic_machine_pools");
    suite.expect(recommendation.found, "pricing_recommendation_found");
    suite.expect(recommendation.totalMachines == 2, "pricing_recommendation_total_machines");
    suite.expect(recommendation.machineSelections.size() == 2, "pricing_recommendation_selection_count");
    suite.expect(recommendation.hourlyMicrousd == 4'000'000, "pricing_recommendation_hourly_cost");

    bool sawCPU = false;
    bool sawGPU = false;
    for (const MothershipMachineOfferSelection& selection : recommendation.machineSelections)
    {
      if (selection.providerMachineType.equals("cpu.large"_ctv))
      {
        sawCPU = (selection.count == 1);
      }
      else if (selection.providerMachineType.equals("gpu.large"_ctv))
      {
        sawGPU = (selection.count == 1);
      }
    }

    suite.expect(sawCPU, "pricing_recommendation_contains_cpu_selection");
    suite.expect(sawGPU, "pricing_recommendation_contains_gpu_selection");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 1;

    MothershipPlanningApplication storageHeavy = {};
    storageHeavy.name = "storage-heavy"_ctv;
    storageHeavy.instances = 1;
    storageHeavy.config.type = ApplicationType::stateless;
    storageHeavy.config.nLogicalCores = 1;
    storageHeavy.config.memoryMB = 1024;
    storageHeavy.config.storageMB = 30u * 1024u;
    storageHeavy.config.cpuMode = ApplicationCPUMode::shared;
    storageHeavy.config.sharedCPUMillis = 1000;
    request.applications.push_back(storageHeavy);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};
    MothershipProviderMachineOffer offer = makeSurveyedOffer("storage.large"_ctv, MachineConfig::MachineKind::vm, 500'000);
    offer.nLogicalCores = 3;
    offer.nMemoryMB = 6u * 1024u;
    offer.nStorageMBDefault = 20u * 1024u;
    offer.extraStorageMicrousdPerGBHour = 100'000;
    offers.push_back(offer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_realizes_extra_storage_above_default");
    suite.expect(recommendation.found, "pricing_recommendation_realizes_extra_storage_found");
    suite.expect(recommendation.machineSelections.size() == 1, "pricing_recommendation_realizes_extra_storage_selection_count");
    if (recommendation.machineSelections.size() == 1)
    {
      suite.expect(recommendation.machineSelections[0].storageMB == 34u * 1024u, "pricing_recommendation_realizes_extra_storage_selection_storage");
    }
    else
    {
      suite.expect(false, "pricing_recommendation_realizes_extra_storage_selection_storage");
    }
    suite.expect(recommendation.storageHourlyMicrousd == 1'400'000, "pricing_recommendation_realizes_extra_storage_breakdown");
    suite.expect(recommendation.hourlyMicrousd == 1'900'000, "pricing_recommendation_realizes_extra_storage_total");
  }

  {
    MothershipClusterRecommendationRequest request = {};
    request.country = "United States"_ctv;
    request.billingModel = ProviderMachineBillingModel::hourly;
    request.minMachines = 3;

    MothershipPlanningApplication frontend = {};
    frontend.name = "frontend"_ctv;
    frontend.instances = 1;
    frontend.config.type = ApplicationType::stateless;
    frontend.config.nLogicalCores = 1;
    frontend.config.memoryMB = 2u * 1024u;
    frontend.config.filesystemMB = 1024;
    frontend.config.cpuMode = ApplicationCPUMode::shared;
    frontend.config.sharedCPUMillis = 1000;
    frontend.config.nicSpeedGbps = 25;
    request.applications.push_back(frontend);

    MothershipPlanningApplication memoryHeavy = {};
    memoryHeavy.name = "memory-heavy"_ctv;
    memoryHeavy.instances = 1;
    memoryHeavy.config.type = ApplicationType::stateless;
    memoryHeavy.config.nLogicalCores = 2;
    memoryHeavy.config.memoryMB = 24u * 1024u;
    memoryHeavy.config.filesystemMB = 1024;
    memoryHeavy.config.cpuMode = ApplicationCPUMode::shared;
    memoryHeavy.config.sharedCPUMillis = 2000;
    request.applications.push_back(memoryHeavy);

    MothershipPlanningApplication gpuHeavy = {};
    gpuHeavy.name = "gpu-heavy"_ctv;
    gpuHeavy.instances = 1;
    gpuHeavy.config.type = ApplicationType::stateless;
    gpuHeavy.config.nLogicalCores = 2;
    gpuHeavy.config.memoryMB = 8u * 1024u;
    gpuHeavy.config.filesystemMB = 1024;
    gpuHeavy.config.cpuMode = ApplicationCPUMode::shared;
    gpuHeavy.config.sharedCPUMillis = 2000;
    gpuHeavy.config.minGPUs = 1;
    gpuHeavy.config.gpuMemoryGB = 24;
    request.applications.push_back(gpuHeavy);

    MothershipProviderScopeTarget target = {};
    target.provider = MothershipClusterProvider::aws;
    target.providerScope = "us-east-1"_ctv;

    Vector<MothershipProviderMachineOffer> offers = {};

    MothershipProviderMachineOffer cpuOffer = makeSurveyedOffer("cpu.large"_ctv, MachineConfig::MachineKind::vm, 500'000);
    cpuOffer.nLogicalCores = 3;
    cpuOffer.nMemoryMB = 6u * 1024u;
    cpuOffer.nicSpeedMbps = 25'000;
    offers.push_back(cpuOffer);

    MothershipProviderMachineOffer memoryOffer = makeSurveyedOffer("mem.large"_ctv, MachineConfig::MachineKind::vm, 700'000);
    memoryOffer.nLogicalCores = 4;
    memoryOffer.nMemoryMB = 28u * 1024u;
    memoryOffer.nicSpeedMbps = 10'000;
    offers.push_back(memoryOffer);

    MothershipProviderMachineOffer gpuOffer = makeSurveyedOffer("gpu.large"_ctv, MachineConfig::MachineKind::vm, 900'000);
    gpuOffer.nLogicalCores = 4;
    gpuOffer.nMemoryMB = 12u * 1024u;
    gpuOffer.gpuCount = 1;
    gpuOffer.gpuMemoryMBPerDevice = 24u * 1024u;
    gpuOffer.nicSpeedMbps = 10'000;
    offers.push_back(gpuOffer);

    MothershipClusterRecommendation recommendation = {};
    suite.expect(
        mothershipRecommendClusterForApplications(request, offers, target, recommendation),
        "pricing_recommendation_supports_three_machine_types");
    suite.expect(recommendation.found, "pricing_recommendation_supports_three_machine_types_found");
    suite.expect(recommendation.totalMachines == 3, "pricing_recommendation_supports_three_machine_types_total");
    suite.expect(recommendation.machineSelections.size() == 3, "pricing_recommendation_supports_three_machine_types_selection_count");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "cpu.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_cpu");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "mem.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_mem");
    suite.expect(selectionVectorContainsType(recommendation.machineSelections, "gpu.large"_ctv, 1), "pricing_recommendation_supports_three_machine_types_contains_gpu");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"all\"]", json, doc, parser), "pricing_parse_providers_all_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure), "pricing_parse_providers_all");
    suite.expect(allProviders, "pricing_parse_providers_all_flag");
    suite.expect(providers.empty(), "pricing_parse_providers_all_vector_empty");
    suite.expect(failure.size() == 0, "pricing_parse_providers_all_no_failure");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"aws\",\"azure\"]", json, doc, parser), "pricing_parse_providers_explicit_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure), "pricing_parse_providers_explicit");
    suite.expect(allProviders == false, "pricing_parse_providers_explicit_not_all");
    suite.expect(providers.size() == 2, "pricing_parse_providers_explicit_count");
    suite.expect(providerVectorContains(providers, MothershipClusterProvider::aws), "pricing_parse_providers_explicit_contains_aws");
    suite.expect(providerVectorContains(providers, MothershipClusterProvider::azure), "pricing_parse_providers_explicit_contains_azure");
  }

  {
    simdjson::dom::parser parser;
    simdjson::dom::element doc;
    String json = {};
    suite.expect(parseJSON("[\"all\",\"aws\"]", json, doc, parser), "pricing_parse_providers_mixed_json");

    Vector<MothershipClusterProvider> providers = {};
    bool allProviders = false;
    String failure = {};
    suite.expect(mothershipParsePricingProvidersJSON(doc, providers, allProviders, &failure) == false, "pricing_parse_providers_mixed_rejected");
    suite.expect(failure.equals("providers may specify 'all' or explicit providers, not both"_ctv), "pricing_parse_providers_mixed_reason");
  }

  {
    MothershipProviderMachineOffer offer = {};
    offer.provider = MothershipClusterProvider::azure;
    offer.providerScope = "eastus"_ctv;
    offer.country = "United States"_ctv;
    offer.region = "eastus"_ctv;
    offer.zone = "1"_ctv;
    offer.providerMachineType = "Standard_B1s"_ctv;
    offer.billingModel = ProviderMachineBillingModel::spot;
    offer.kind = MachineConfig::MachineKind::vm;
    offer.nLogicalCores = 1;
    offer.nMemoryMB = 1024;
    offer.nStorageMBDefault = 30'720;
    offer.providesHostPublic4 = true;
    offer.freeTierEligible = true;
    offer.hourlyMicrousd = 12'345;

    String encoded = {};
    BitseryEngine::serialize(encoded, offer);
    MothershipProviderMachineOffer decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(encoded, decoded), "pricing_offer_roundtrip_deserializes");
    suite.expect(decoded.billingModel == ProviderMachineBillingModel::spot, "pricing_offer_roundtrip_billing_model");
    suite.expect(decoded.freeTierEligible, "pricing_offer_roundtrip_free_tier");
    suite.expect(decoded.hourlyMicrousd == 12'345, "pricing_offer_roundtrip_hourly_microusd");
  }

  {
    suite.expect(
        mothershipAwsFreeTierEligible("t2.micro"_ctv, ProviderMachineBillingModel::hourly),
        "pricing_aws_free_tier_accepts_t2_micro");
    suite.expect(
        mothershipAwsFreeTierEligible("t3.micro"_ctv, ProviderMachineBillingModel::hourly),
        "pricing_aws_free_tier_accepts_t3_micro");
    suite.expect(
        mothershipAwsFreeTierEligible("c7i-flex.large"_ctv, ProviderMachineBillingModel::hourly) == false,
        "pricing_aws_free_tier_rejects_c7i_flex_large");
  }

  {
    std::string scratchPath = prodigyTestScratchTemplate("prodigy-mothership-pricing-unit-XXXXXX"); char *scratch = scratchPath.data();
    char *created = mkdtemp(scratch);
    suite.expect(created != nullptr, "pricing_targets_mkdtemp_created");
    if (created != nullptr)
    {
      ScopedEnvVar dbOverride("PRODIGY_MOTHERSHIP_TIDESDB_PATH", created);
      String failure = {};

      {
        MothershipProviderCredentialRegistry registry = MothershipProviderCredentialRegistry();

        MothershipProviderCredential awsCredential = {};
        awsCredential.name = "aws-priced"_ctv;
        awsCredential.provider = MothershipClusterProvider::aws;
        awsCredential.material = "aws-secret"_ctv;
        awsCredential.scope = "us-east-1"_ctv;
        suite.expect(registry.createCredential(awsCredential, nullptr, &failure), "pricing_targets_create_aws_credential");

        MothershipProviderCredential gcpCredential = {};
        gcpCredential.name = "gcp-priced"_ctv;
        gcpCredential.provider = MothershipClusterProvider::gcp;
        gcpCredential.material = "gcp-secret"_ctv;
        gcpCredential.scope = "us-central1-a"_ctv;
        suite.expect(registry.createCredential(gcpCredential, nullptr, &failure), "pricing_targets_create_gcp_credential");

        MothershipProviderCredential azureNoScope = {};
        azureNoScope.name = "azure-noscope"_ctv;
        azureNoScope.provider = MothershipClusterProvider::azure;
        azureNoScope.material = "azure-secret"_ctv;
        suite.expect(registry.createCredential(azureNoScope, nullptr, &failure), "pricing_targets_create_azure_noscope_credential");
      }

      Vector<MothershipClusterProvider> requestedProviders = {};
      Vector<String> requestedCredentialNames = {};
      MothershipPricingResolvedTargets resolved = {};
      suite.expect(mothershipResolveStoredPricingTargets(requestedProviders, requestedCredentialNames, resolved, &failure), "pricing_targets_resolve_all_supported_providers");
      suite.expect(resolved.targets.size() == 2, "pricing_targets_resolve_target_count");
      suite.expect(targetVectorContains(resolved.targets, MothershipClusterProvider::aws, "us-east-1"_ctv, "aws-priced"_ctv), "pricing_targets_resolve_contains_aws");
      suite.expect(targetVectorContains(resolved.targets, MothershipClusterProvider::gcp, "us-central1-a"_ctv, "gcp-priced"_ctv), "pricing_targets_resolve_contains_gcp");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::azure), "pricing_targets_resolve_reports_missing_azure");
      suite.expect(stringVectorContains(resolved.skippedCredentialNames, "azure-noscope"_ctv), "pricing_targets_resolve_reports_skipped_noscope");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::aws) == false, "pricing_targets_resolve_no_missing_aws");
      suite.expect(providerVectorContains(resolved.missingCredentialProviders, MothershipClusterProvider::gcp) == false, "pricing_targets_resolve_no_missing_gcp");

      Vector<MothershipClusterProvider> explicitUnsupportedProviders = {};
      explicitUnsupportedProviders.push_back(MothershipClusterProvider::vultr);
      resolved = {};
      suite.expect(mothershipResolveStoredPricingTargets(explicitUnsupportedProviders, requestedCredentialNames, resolved, &failure), "pricing_targets_resolve_unsupported_provider");
      suite.expect(providerVectorContains(resolved.unsupportedProviders, MothershipClusterProvider::vultr), "pricing_targets_resolve_reports_unsupported_provider");

      std::filesystem::remove_all(created);
    }
  }

  basics_log("SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
