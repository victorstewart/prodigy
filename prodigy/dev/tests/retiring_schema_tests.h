#pragma once

static void testRetiringSchemaStorage(TestSuite& suite)
{
  for (auto kind : {MachineConfig::MachineKind::bareMetal, MachineConfig::MachineKind::vm})
  for (bool capacity : {false, true})
  {
    ProdigyManagedMachineSchema schema = {};
    schema.schema.assign("a"_ctv);
    schema.kind = kind;
    schema.budget = 3;
    if (capacity) schema.deployable = {4, 8192, 128, 1024};

    // A one-byte text length and one-byte name precede the kind.
    String original;
    if (!suite.require(BitseryEngine::serialize(original, schema) && original.size() > 2 &&
                       uint8_t(original[2]) == (uint8_t(kind) | (capacity ? 0x80 : 0)),
                       "retiring_schema_keeps_original_kind_byte")) return;
    auto marked = schema;
    marked.retiring = true;
    String encoded;
    String expected = original;
    expected[2] |= 0x40;
    suite.expect(marked != schema && BitseryEngine::serialize(encoded, marked) && encoded == expected,
                 "retiring_schema_changes_only_retirement_bit");

    ProdigyManagedMachineSchema decoded = {};
    suite.expect(BitseryEngine::deserializeSafe(expected, decoded) && decoded == marked &&
                 BitseryEngine::deserializeSafe(original, decoded) && decoded == schema,
                 "retiring_schema_reads_mark_and_clears_it_on_legacy_record");
    expected[2] |= 0x20;
    suite.expect(!BitseryEngine::deserializeSafe(expected, decoded), "retiring_schema_rejects_unknown_kind_bits");
  }

  ProdigyMasterAuthorityRuntimeState state = {}, restored = {};
  ProdigyManagedMachineSchemaPatch patch = {}, decodedPatch = {};
  patch.schema.assign("a"_ctv);
  patch.hasKind = true;
  patch.hasBudget = true;
  patch.budget = 2;
  if (!suite.require(prodigyUpsertManagedMachineSchema(state.machineSchemas, patch) &&
                     !state.machineSchemas.front().retiring, "retiring_schema_patch_creates_active_type")) return;
  state.machineSchemas.front().retiring = true;
  patch.budget = 4;
  String snapshot;
  suite.expect(prodigyUpsertManagedMachineSchema(state.machineSchemas, patch) &&
               BitseryEngine::serialize(snapshot, state) && BitseryEngine::deserializeSafe(snapshot, restored) &&
               restored.machineSchemas.size() == 1 && restored.machineSchemas.front().retiring &&
               restored.machineSchemas.front().budget == 4, "retiring_schema_survives_patch_and_authority_restore");

  patch.kind = MachineConfig::MachineKind(0x41);
  String forged;
  suite.expect(BitseryEngine::serialize(forged, patch) && !BitseryEngine::deserializeSafe(forged, decodedPatch) &&
               !prodigyUpsertManagedMachineSchema(state.machineSchemas, patch),
               "retiring_schema_rejects_retirement_bit_on_patch");
}
