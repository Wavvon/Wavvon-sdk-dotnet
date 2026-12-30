using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;
using static Wavvon.Sdk.Tests.ConformanceTests;

namespace Wavvon.Sdk.Tests;

/// <summary>
/// The control chain, recovery, WebAuthn and identity-record vectors of Wavvon-server's
/// wire-vectors.json (identity-control.md, identity-recovery-flow.md, multi-device-dms.md):
/// signing bytes, signatures and record hashes, a whole genesis -> transfer -> recovery chain
/// verified with its evidence, and the chain rules (era, rollback, fork).
/// </summary>
public sealed class ControlConformanceTests
{
    private static void SignCheck(JsonNode v, byte[] signing, string signatureField = "signature")
    {
        Assert.Equal(S(v, "signing_bytes"), Hex(signing));
        using var signer = Identity.FromSeed(S(v, "inputs.signer_seed"));
        Assert.Equal(S(v, signatureField), Hex(signer.Sign(signing)));
    }

    private static ulong U(JsonNode v, string path) => path.Split('.').Aggregate(v, (n, k) => n[k]!).GetValue<ulong>();

    private static List<string> Strings(JsonNode? a) => a is JsonArray arr ? [.. arr.Select(x => x!.GetValue<string>())] : [];

    private static byte[] IdleSigningBytes(JsonNode i)
    {
        var o = Wire.Tag("wavvon/device-idle/v2");
        Wire.Str(o, S(i, "identity_id"));
        Wire.U64(o, U(i, "control_seq"));
        Wire.Str(o, S(i, "device_id"));
        Wire.U32(o, i["max_idle_days"]!.GetValue<uint>());
        Wire.U64(o, U(i, "sequence"));
        Wire.U64(o, U(i, "issued_at"));
        return [.. o];
    }

    private static string IdleHash()
    {
        var v = Vector("device_idle");
        return Wire.SignedRecordHash(IdleSigningBytes(v["inputs"]!), S(v, "signature"));
    }

    internal static HomeHubList HomeHubs()
    {
        var v = Vector("home_hub_list");
        var i = v["inputs"]!;
        return new HomeHubList
        {
            IdentityId = S(i, "identity_id"),
            ControlSeq = U(i, "control_seq"),
            Hubs = Strings(i["hubs"]),
            IssuedAt = U(i, "issued_at"),
            Sequence = U(i, "sequence"),
            Signature = S(v, "signature"),
        };
    }

    internal static SubkeyCert Cert()
    {
        var v = Vector("subkey_cert");
        var i = v["inputs"]!;
        Assert.Null(i["not_after"]);
        return new SubkeyCert
        {
            IdentityId = S(i, "identity_id"),
            ControlSeq = U(i, "control_seq"),
            SubkeyPubkey = S(i, "subkey_pubkey"),
            DeviceLabel = S(i, "device_label"),
            IssuedAt = U(i, "issued_at"),
            FallbackHubs = Strings(i["fallback_hubs"]),
            Signature = S(v, "signature"),
        };
    }

    private static JsonObject Policy()
    {
        var v = Vector("recovery_policy");
        var i = v["inputs"]!;
        var factors = new JsonArray();
        foreach (var x in i["factors"]!.AsArray())
        {
            var data = new JsonArray([.. Strings(x!["public_data"]).Select(s => (JsonNode?)JsonValue.Create(s))]);
            foreach (var pk in (x["passkeys"] as JsonArray) ?? [])
            {
                data.Add(new PasskeyCredential(S(pk!, "hub_pubkey"), S(pk!, "rp_id"), S(pk!, "credential_id"), pk!["alg"]!.GetValue<int>(), S(pk!, "public_key")).Datum());
            }
            factors.Add(new JsonObject { ["factor_id"] = S(x, "factor_id"), ["kind"] = S(x, "kind"), ["public_data"] = data });
        }
        return new JsonObject
        {
            ["identity_id"] = S(i, "identity_id"),
            ["control_seq"] = U(i, "control_seq"),
            ["sequence"] = U(i, "sequence"),
            ["threshold"] = i["threshold"]!.GetValue<uint>(),
            ["wait_seconds"] = U(i, "wait_seconds"),
            ["home_hubs"] = i["home_hubs"]!.DeepClone(),
            ["factors"] = factors,
            ["issued_at"] = U(i, "issued_at"),
            ["signature"] = S(v, "signature"),
        };
    }

    private static T As<T>(JsonNode n) => n.Deserialize<T>(WavvonJson.Options)!;

    private static JsonObject Request()
    {
        var v = Vector("recovery_request");
        var i = v["inputs"]!;
        return new JsonObject
        {
            ["identity_id"] = S(i, "identity_id"),
            ["request_id"] = S(i, "request_id"),
            ["running_hub"] = S(i, "running_hub"),
            ["based_on_seq"] = U(i, "based_on_seq"),
            ["policy_hash"] = RecoveryEvidence.PolicyHash(As<RecoveryPolicy>(Policy())),
            ["home_hubs_hash"] = Wire.HomeHubListHash(HomeHubs()),
            ["new_controller"] = S(i, "new_controller"),
            ["new_subkey"] = S(i, "new_subkey"),
            ["device_label"] = S(i, "device_label"),
            ["opened_at"] = U(i, "opened_at"),
            ["signature"] = S(v, "signature"),
        };
    }

    private static JsonObject Attestation(string requestHash)
    {
        var v = Vector("factor_attestation");
        var i = v["inputs"]!;
        return new JsonObject
        {
            ["identity_id"] = S(i, "identity_id"),
            ["request_hash"] = requestHash,
            ["factor_id"] = S(i, "factor_id"),
            ["kind"] = S(i, "kind"),
            ["hub_pubkey"] = S(i, "hub_pubkey"),
            ["attested_at"] = U(i, "attested_at"),
            ["signature"] = S(v, "signature"),
        };
    }

    private static JsonObject Vouch(string requestHash)
    {
        var v = Vector("recovery_vouch");
        var i = v["inputs"]!;
        return new JsonObject
        {
            ["hub_pubkey"] = S(i, "hub_pubkey"),
            ["request_hash"] = requestHash,
            ["factor_ids"] = i["factor_ids"]!.DeepClone(),
            ["opened_at"] = U(i, "opened_at"),
            ["vouched_at"] = U(i, "vouched_at"),
            ["signature"] = S(v, "signature"),
        };
    }

    private static JsonObject Evidence()
    {
        var request = Request();
        var rh = RecoveryEvidence.RequestHash(As<RecoveryRequest>(request));
        var phrase = Vector("recovery_phrase");
        return new JsonObject
        {
            ["request"] = request,
            ["policy"] = Policy(),
            ["proofs"] = new JsonArray(
                new JsonObject { ["kind"] = "phrase", ["factor_id"] = S(phrase, "inputs.factor_id"), ["signature"] = S(phrase, "proof_signature") },
                new JsonObject { ["kind"] = "totp", ["attestation"] = Attestation(rh) }),
            ["vouch"] = Vouch(rh),
        };
    }

    private static ControlRecord Record(string name)
    {
        var v = Vector(name);
        var i = v["inputs"]!;
        List<string> carried = [];
        foreach (var n in Strings(i["carried_record_vectors"]))
        {
            carried.Add(n switch
            {
                "device_idle" => IdleHash(),
                "home_hub_list" => Wire.HomeHubListHash(HomeHubs()),
                "recovery_policy" => RecoveryEvidence.PolicyHash(As<RecoveryPolicy>(Policy())),
                _ => throw new InvalidOperationException($"carried record vector {n} is not modelled here"),
            });
        }
        var r = new ControlRecord
        {
            IdentityId = S(i, "identity_id"),
            Sequence = U(i, "sequence"),
            PrevHash = i["prev"] is null ? "" : S(Vector(S(i, "prev")), "record_hash"),
            Kind = S(i, "kind"),
            ControllerPubkey = S(i, "controller_pubkey"),
            ControllerSubkey = S(i, "controller_subkey"),
            CarriedSubkeys = Strings(i["carried_subkeys"]),
            CarriedRecords = carried,
            IssuedAt = U(i, "issued_at"),
            Signature = S(v, "signature"),
        };
        return r.Kind == ControlKind.Recovery
            ? r with { Evidence = JsonSerializer.SerializeToElement(Evidence()), EvidenceHash = S(v, "evidence_hash") }
            : r;
    }

    /// <summary>The vector chain at each length: genesis; + transfer; + recovery.</summary>
    internal static List<ControlChain> Chains()
    {
        List<ControlRecord> records = [Record("control_genesis"), Record("control_transfer"), Record("control_recovery")];
        return [.. Enumerable.Range(1, 3).Select(n => ControlChain.Verify(records[0].IdentityId, records.Take(n)))];
    }

    [Theory]
    [InlineData("control_genesis")]
    [InlineData("control_transfer")]
    [InlineData("control_transfer_fork")]
    [InlineData("control_recovery")]
    public void ControlRecordSigningBytesSignatureAndHash(string name)
    {
        var v = Vector(name);
        var r = Record(name);
        SignCheck(v, ControlChain.SigningBytes(r));
        Assert.Equal(S(v, "record_hash"), ControlChain.RecordHash(r));
        if (r.Kind == ControlKind.Recovery)
        {
            Assert.Equal(S(v, "evidence_hash"), r.Evidence!.Value.Deserialize<RecoveryEvidence>(WavvonJson.Options)!.Hash());
        }
    }

    [Theory]
    [InlineData("controller_pubkey")]
    [InlineData("genesis_pubkey")]
    [InlineData("new_key_pubkey")]
    public void PublicKeysOfTheSeeds(string name)
    {
        var v = Vector(name);
        using var key = Identity.FromSeed(S(v, "inputs.seed"));
        Assert.Equal(S(v, "public_key"), key.PublicKey);
    }

    [Fact]
    public void RecoveryPolicySigningBytesHashAndRules()
    {
        var v = Vector("recovery_policy");
        var p = As<RecoveryPolicy>(Policy());
        SignCheck(v, RecoveryEvidence.PolicySigningBytes(p));
        Assert.Equal(S(v, "record_hash"), RecoveryEvidence.PolicyHash(p));
        RecoveryEvidence.ValidatePolicy(p);
        var reordered = p with { Factors = [p.Factors[2], p.Factors[0], p.Factors[1]] };
        Assert.Equal(S(v, "signing_bytes"), Hex(RecoveryEvidence.PolicySigningBytes(reordered)));
    }

    [Fact]
    public void Recovery_policy_rules()
    {
        var cases = Vector("recovery_policy_rules")["cases"]!.AsArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var json = Policy();
            json["threshold"] = c!["threshold"]!.GetValue<uint>();
            json["factors"] = c["factors"]!.DeepClone();
            var p = As<RecoveryPolicy>(json);
            var error = Xunit.Record.Exception(() => RecoveryEvidence.ValidatePolicy(p));
            Assert.True(c["valid"]!.GetValue<bool>() == error is null, $"{c["name"]}: {error?.Message}");
            Assert.True(error is null or ControlChainException);
        }
    }

    [Fact]
    public void RecoveryRequestSigningBytesHashAndChallenge()
    {
        var v = Vector("recovery_request");
        var r = As<RecoveryRequest>(Request());
        SignCheck(v, RecoveryEvidence.RequestSigningBytes(r));
        Assert.Equal(S(v, "request_hash"), RecoveryEvidence.RequestHash(r));
        Assert.Equal(S(v, "webauthn_challenge"), Hex(RecoveryEvidence.WebAuthnChallenge(r)));
    }

    [Fact]
    public void RecoveryProofsSigningBytes()
    {
        var rh = S(Vector("recovery_request"), "request_hash");
        SignCheck(Vector("factor_attestation"), RecoveryEvidence.AttestationSigningBytes(As<FactorAttestation>(Attestation(rh))));
        SignCheck(Vector("recovery_vouch"), RecoveryEvidence.VouchSigningBytes(As<RecoveryVouch>(Vouch(rh))));
        var phrase = Vector("recovery_phrase");
        var signing = RecoveryEvidence.PhraseProofSigningBytes(rh, S(phrase, "inputs.factor_id"));
        Assert.Equal(S(phrase, "proof_signing_bytes"), Hex(signing));
        Assert.True(Wire.VerifyHex(S(phrase, "ed_public_key"), signing, S(phrase, "proof_signature")));
        var g = Vector("guardian_approval");
        var i = g["inputs"]!;
        SignCheck(g, RecoveryEvidence.ApprovalSigningBytes(S(i, "identity_id"), rh, S(i, "factor_id"), S(i, "salt"), U(i, "approved_at")));
        Assert.Equal(S(g, "commitment"), RecoveryEvidence.FriendCommitment(S(i, "salt"), S(i, "friend_id")));
    }

    [Theory]
    [InlineData("webauthn_es256")]
    [InlineData("webauthn_rs256")]
    [InlineData("webauthn_eddsa")]
    public void WebAuthnAssertionVerifiesAndRefusesTampering(string name)
    {
        var i = Vector(name)["inputs"]!;
        var cred = new PasskeyCredential("", S(i, "rp_id"), S(i, "credential_id"), i["alg"]!.GetValue<int>(), S(i, "public_key"));
        var challenge = Convert.FromHexString(S(i, "challenge"));
        var a = new WebAuthnAssertion
        {
            CredentialIdHex = S(i, "credential_id"),
            AuthenticatorDataHex = S(i, "authenticator_data"),
            ClientDataJson = S(i, "client_data_json"),
            SignatureHex = S(i, "signature"),
        };
        WebAuthn.VerifyAssertion(cred, challenge, a);
        var other = (byte[])challenge.Clone();
        other[0] ^= 1;
        Assert.Throws<ControlChainException>(() => WebAuthn.VerifyAssertion(cred, other, a));
        Assert.Throws<ControlChainException>(() => WebAuthn.VerifyAssertion(cred with { RpId = "hub-b.example" }, challenge, a));
        var sig = Convert.FromHexString(a.SignatureHex);
        sig[^1] ^= 1;
        Assert.Throws<ControlChainException>(() => WebAuthn.VerifyAssertion(cred, challenge, a with { SignatureHex = Hex(sig) }));
    }

    [Fact]
    public void ChainVerifiesWithItsEvidenceAndRefusesRollbackAndTampering()
    {
        var chains = Chains();
        var full = chains[2];
        var rec = Vector("control_recovery");
        Assert.Equal(2UL, full.Sequence);
        Assert.Equal(S(rec, "record_hash"), full.HeadHash);
        Assert.Equal(2UL, full.LastRecovery);
        Assert.Equal(S(rec, "inputs.controller_subkey"), full.MasterSubkey);

        Assert.Equal(ChainVerdict.Advances, ControlChain.Compare(chains[0], full).Verdict);
        var e = Assert.Throws<ControlRollbackException>(() => ControlChain.Compare(full, chains[1], "https://behind.example"));
        Assert.Equal((2UL, 1UL), (e.PinnedSequence, e.ServedSequence));

        // Tampered evidence: the record still names the vector's hash.
        var evidence = Evidence();
        evidence["vouch"]!["vouched_at"] = U(evidence, "vouch.vouched_at") - 1;
        List<ControlRecord> tampered = [.. full.Records];
        tampered[2] = tampered[2] with { Evidence = JsonSerializer.SerializeToElement(evidence) };
        Assert.Throws<ControlChainException>(() => ControlChain.Verify(full.IdentityId, tampered));
        // A recovery without its evidence.
        List<ControlRecord> bare = [.. full.Records];
        bare[2] = bare[2] with { Evidence = null };
        Assert.Throws<ControlChainException>(() => ControlChain.Verify(full.IdentityId, bare));
        // Another identity.
        Assert.Throws<ControlChainException>(() => ControlChain.Verify(string.Concat(Enumerable.Repeat("ab", 32)), full.Records));

        // Round trip through JSON, as the hubs serve it.
        var json = JsonSerializer.Serialize(full.Records, WavvonJson.Options);
        var back = JsonSerializer.Deserialize<List<ControlRecord>>(json, WavvonJson.Options)!;
        Assert.Equal(full.HeadHash, ControlChain.Verify(full.IdentityId, back).HeadHash);
    }

    [Fact]
    public void TwoTransfersOffOneHeadAreAConflict()
    {
        var chains = Chains();
        var genesis = chains[1].Records[0];
        using var controller = Identity.FromSeed(S(Vector("controller_pubkey"), "inputs.seed"));
        var subkey3 = S(Vector("control_recovery"), "inputs.controller_subkey");
        var other = new ControlRecord
        {
            IdentityId = genesis.IdentityId,
            Sequence = 1,
            PrevHash = ControlChain.RecordHash(genesis),
            Kind = ControlKind.Transfer,
            ControllerPubkey = S(Vector("new_key_pubkey"), "public_key"),
            ControllerSubkey = subkey3,
            CarriedSubkeys = [subkey3, genesis.ControllerSubkey],
            IssuedAt = 1700001001,
            Signature = "",
        };
        other = other with { Signature = Hex(controller.Sign(ControlChain.SigningBytes(other))) };
        var forked = ControlChain.Verify(genesis.IdentityId, [genesis, other]);
        Assert.Throws<IdentityConflictException>(() => ControlChain.Compare(chains[1], forked));
        Assert.Equal(ForkOutcome.Conflict, ControlChain.ForkWinner(chains[1].Records[1], other));
    }

    [Fact]
    public void ARecoveryWinsOverATransferWithALowerHash()
    {
        var chains = Chains();
        var full = chains[2];
        var fork = Record("control_transfer_fork");
        Assert.True(string.CompareOrdinal(ControlChain.RecordHash(fork), full.HeadHash) < 0);
        Assert.Equal("control_recovery", S(Vector("control_transfer_fork"), "winner"));
        Assert.Equal(ForkOutcome.KeepFirst, ControlChain.ForkWinner(full.Head, fork));
        Assert.Equal(ForkOutcome.KeepSecond, ControlChain.ForkWinner(fork, full.Head));
        var transferred = ControlChain.Verify(full.IdentityId, [.. chains[1].Records, fork]);
        Assert.Equal(ChainVerdict.Replaced, ControlChain.Compare(transferred, full).Verdict);
        Assert.Equal(ChainVerdict.Loses, ControlChain.Compare(full, transferred).Verdict);
    }

    [Fact]
    public void ARecoveryNeedsAPolicyTheChainCarries()
    {
        var records = Chains()[2].Records;
        ControlRecord Signed(ControlRecord r, string key)
        {
            using var signer = Identity.FromSeed(S(Vector(key), "inputs.seed"));
            return r with { Signature = Hex(signer.Sign(ControlChain.SigningBytes(r))) };
        }
        var bare = Signed(records[1] with { CarriedRecords = [] }, "controller_pubkey");
        var recovery = Signed(records[2] with { PrevHash = ControlChain.RecordHash(bare) }, "new_key_pubkey");
        var e = Assert.Throws<ControlChainException>(() => ControlChain.Verify(bare.IdentityId, [records[0], bare, recovery]));
        Assert.Contains("does not carry that policy", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void SubkeyCertSigningBytesAndEra()
    {
        var v = Vector("subkey_cert");
        var cert = Cert();
        SignCheck(v, Wire.CertSigningBytes(cert));
        var chains = Chains();
        chains[0].VerifyCert(cert);
        // The transfer carries the subkey; the recovery unlinks it.
        chains[1].VerifyCert(cert);
        Assert.False(chains[2].CertIsLive(cert));
        Assert.False(chains[0].CertIsLive(cert with { DeviceLabel = "phone" }));
        using var controller = Identity.FromSeed(S(v, "inputs.signer_seed"));
        var built = Wire.BuildCert(m => controller.Sign(m), cert.IdentityId, cert.ControlSeq, cert.SubkeyPubkey, cert.DeviceLabel, cert.IssuedAt);
        Assert.Equal(cert.Signature, built.Signature);
    }

    [Fact]
    public void HomeHubListSigningBytesAndEra()
    {
        var v = Vector("home_hub_list");
        var list = HomeHubs();
        SignCheck(v, Wire.HomeHubListSigningBytes(list));
        using var controller = Identity.FromSeed(S(v, "inputs.signer_seed"));
        var built = Wire.BuildHomeHubList(m => controller.Sign(m), list.IdentityId, list.ControlSeq, list.Hubs, list.IssuedAt, list.Sequence);
        Assert.Equal(list.Signature, built.Signature);
        var chains = Chains();
        Assert.True(Wire.VerifyHomeHubList(list, chains[1]));
        // Carried by the recovery.
        Assert.True(Wire.VerifyHomeHubList(list, chains[2]));
        Assert.False(Wire.VerifyHomeHubList(list, chains[0]));
        Assert.False(Wire.VerifyHomeHubList(list with { Sequence = list.Sequence + 1 }, chains[1]));
    }

    [Fact]
    public void DeviceDhKeyRecordSigningBytesAndChecks()
    {
        var v = Vector("device_dh_key");
        var i = v["inputs"]!;
        Assert.Equal("subkey_cert", S(i, "signer_cert"));
        SignCheck(v, Wire.DeviceKeySigningBytes(S(i, "identity_id"), S(i, "device_id"), S(i, "signer_pubkey"), S(i, "dh_pubkey"), S(i, "label"), U(i, "issued_at")));
        using var device = Identity.FromSeed(S(i, "signer_seed"));
        var record = Wire.BuildDeviceKeyRecord(device, Cert(), S(i, "device_id"), S(i, "dh_pubkey"), S(i, "label"), U(i, "issued_at"));
        Assert.Equal(S(v, "signature"), record.Signature);
        Assert.Equal(S(i, "signer_pubkey"), record.SignerPubkey);
        var chains = Chains();
        Assert.True(Wire.VerifyDeviceKeyRecord(record, chains[0]));
        Assert.True(Wire.VerifyDeviceKeyRecord(record, chains[1]));
        Assert.False(Wire.VerifyDeviceKeyRecord(record, chains[2]));
        Assert.False(Wire.VerifyDeviceKeyRecord(record, null));
        Assert.False(Wire.VerifyDeviceKeyRecord(record with { DhPubkeyHex = string.Concat(Enumerable.Repeat("ab", 32)) }, chains[0]));
        Assert.False(Wire.VerifyDeviceKeyRecord(record with { SignerCert = record.SignerCert with { SubkeyPubkey = S(i, "identity_id") } }, chains[0]));
        Assert.False(Wire.VerifyDeviceKeyRecord(record with { SignerCert = record.SignerCert with { NotAfter = 10 } }, chains[0], 20));
    }

    [Fact]
    public void ProgramIdentityKeyFileRoundTripsAndSignsIn()
    {
        using var made = ProgramIdentity.Create("bot", 1700000000);
        Assert.True(made.IsMaster);
        Assert.True(made.IsProgram);
        Assert.Equal(0UL, made.Chain.Sequence);
        made.Chain.VerifyCert(made.Cert);
        Assert.Equal(made.PublicKey, made.Chain.MasterSubkey);
        Assert.NotEqual(made.IdentityId, made.PublicKey);

        var json = made.KeyFileJson();
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("wavvon.identity-keys", doc.RootElement.GetProperty("format").GetString());
        Assert.Equal(1, doc.RootElement.GetProperty("v").GetInt32());
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("cert").GetProperty("not_after").ValueKind);
        Assert.True(doc.RootElement.GetProperty("program").GetBoolean());

        using var loaded = ProgramIdentity.Load(json);
        Assert.Equal(made.IdentityId, loaded.IdentityId);
        Assert.Equal(made.PublicKey, loaded.PublicKey);
        Assert.True(loaded.IsMaster);
        Assert.Equal(made.Chain.HeadHash, loaded.Chain.HeadHash);
        var message = RandomNumberGenerator.GetBytes(16);
        Assert.True(Identity.Verify(made.PublicKey, message, loaded.Sign(message)));

        Assert.Throws<FormatException>(() => ProgramIdentity.Load("{\"format\":\"something-else\",\"v\":1}"));
        var foreign = JsonNode.Parse(json)!;
        foreign["subkey_seed_hex"] = string.Concat(Enumerable.Repeat("11", 32));
        Assert.Throws<ControlChainException>(() => ProgramIdentity.Load(foreign.ToJsonString()));
    }
}
