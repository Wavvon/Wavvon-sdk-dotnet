using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NSec.Cryptography;

namespace Wavvon.Sdk;

// The evidence a recovery control record carries, so that any peer can re-check it
// (identity-recovery-flow.md §1, identity-control.md §6): the policy, the request, the guardian
// proofs and the hub's vouch. A port of Wavvon-server crates/identity/src/recovery.rs and
// webauthn.rs, verifying only: a program never sets up or runs a recovery. Pinned by the
// recovery_*, factor_attestation, guardian_approval, control_recovery and webauthn_* vectors.

internal sealed record PolicyHub(string Url, string HubPubkey);

internal sealed record RecoveryFactor
{
    public required string FactorId { get; init; }
    public required string Kind { get; init; }
    public string? AdminHub { get; init; }
    public IReadOnlyList<string> PublicData { get; init; } = [];
}

internal sealed record RecoveryPolicy
{
    public required string IdentityId { get; init; }
    public required ulong ControlSeq { get; init; }
    public required ulong Sequence { get; init; }
    public required uint Threshold { get; init; }
    public required ulong WaitSeconds { get; init; }
    public required IReadOnlyList<PolicyHub> HomeHubs { get; init; }
    public required IReadOnlyList<RecoveryFactor> Factors { get; init; }
    public required ulong IssuedAt { get; init; }
    public required string Signature { get; init; }
}

internal sealed record RecoveryRequest
{
    public required string IdentityId { get; init; }
    public required string RequestId { get; init; }
    public required string RunningHub { get; init; }
    public required ulong BasedOnSeq { get; init; }
    public required string PolicyHash { get; init; }
    public required string HomeHubsHash { get; init; }
    public required string NewController { get; init; }
    public required string NewSubkey { get; init; }
    public required string DeviceLabel { get; init; }
    public required ulong OpenedAt { get; init; }
    public required string Signature { get; init; }
}

internal sealed record FactorAttestation
{
    public required string IdentityId { get; init; }
    public required string RequestHash { get; init; }
    public required string FactorId { get; init; }
    public required string Kind { get; init; }
    public required string HubPubkey { get; init; }
    public required ulong AttestedAt { get; init; }
    public required string Signature { get; init; }
}

internal sealed record WebAuthnAssertion
{
    public required string CredentialIdHex { get; init; }
    public required string AuthenticatorDataHex { get; init; }
    public required string ClientDataJson { get; init; }
    public required string SignatureHex { get; init; }
}

internal sealed record GuardianApproval
{
    public required string IdentityId { get; init; }
    public required string RequestHash { get; init; }
    public required string FactorId { get; init; }
    public required string Salt { get; init; }
    public required ulong ApprovedAt { get; init; }
    public required string SignerPubkey { get; init; }
    public required SubkeyCert SignerCert { get; init; }
    public IReadOnlyList<ControlRecord> SignerChain { get; init; } = [];
    public required string Signature { get; init; }
}

/// <summary>One factor proof; <see cref="Kind"/> says which fields are set (the hub tags it by <c>kind</c>).</summary>
internal sealed record FactorProof
{
    public required string Kind { get; init; }
    public string? FactorId { get; init; }
    public string? Signature { get; init; }
    public FactorAttestation? Attestation { get; init; }
    public string? HubPubkey { get; init; }
    public WebAuthnAssertion? Assertion { get; init; }
    public GuardianApproval? Approval { get; init; }

    /// <summary>The factor proven: a TOTP or admin proof names it in its attestation.</summary>
    public string ProvenFactorId => Kind is "totp" or "admin" && Attestation is { } a ? a.FactorId : FactorId ?? "";
}

internal sealed record RecoveryVouch
{
    public required string HubPubkey { get; init; }
    public required string RequestHash { get; init; }
    public required IReadOnlyList<string> FactorIds { get; init; }
    public required ulong OpenedAt { get; init; }
    public required ulong VouchedAt { get; init; }
    public required string Signature { get; init; }
}

internal sealed record RecoveryEvidence
{
    public required RecoveryRequest Request { get; init; }
    public required RecoveryPolicy Policy { get; init; }
    public IReadOnlyList<FactorProof> Proofs { get; init; } = [];
    public required RecoveryVouch Vouch { get; init; }

    private const ulong MinWaitSeconds = 86400;

    private static string Hash(byte[] signing, string signature)
    {
        try
        {
            return Wire.SignedRecordHash(signing, signature);
        }
        catch (FormatException e)
        {
            throw new ControlChainException("signature is not hex", e);
        }
    }

    /// <summary>The policy's signing input (recovery-policy/v1): hubs sorted by key, factors by id, public data sorted.</summary>
    public static byte[] PolicySigningBytes(RecoveryPolicy p)
    {
        var o = Wire.Tag("wavvon/recovery-policy/v1");
        Wire.Str(o, p.IdentityId);
        Wire.U64(o, p.ControlSeq);
        Wire.U64(o, p.Sequence);
        Wire.U32(o, p.Threshold);
        Wire.U64(o, p.WaitSeconds);
        var hubs = p.HomeHubs.OrderBy(h => h.HubPubkey, StringComparer.Ordinal).ToList();
        Wire.U32(o, (uint)hubs.Count);
        foreach (var h in hubs)
        {
            Wire.Str(o, h.Url);
            Wire.Str(o, h.HubPubkey);
        }
        var factors = p.Factors.OrderBy(f => f.FactorId, StringComparer.Ordinal).ToList();
        Wire.U32(o, (uint)factors.Count);
        foreach (var f in factors)
        {
            Wire.Str(o, f.FactorId);
            Wire.Str(o, f.Kind);
            if (f.AdminHub is { } admin)
            {
                o.Add(1);
                Wire.Str(o, admin);
            }
            else
            {
                o.Add(0);
            }
            Wire.SortedStrs(o, f.PublicData ?? []);
        }
        Wire.U64(o, p.IssuedAt);
        return [.. o];
    }

    public static string PolicyHash(RecoveryPolicy p) => Hash(PolicySigningBytes(p), p.Signature);

    /// <summary>The request's signing input (recovery-request/v2), signed by the new controller.</summary>
    public static byte[] RequestSigningBytes(RecoveryRequest r)
    {
        var o = Wire.Tag("wavvon/recovery-request/v2");
        Wire.Str(o, r.IdentityId);
        Wire.Str(o, r.RequestId);
        Wire.Str(o, r.RunningHub);
        Wire.U64(o, r.BasedOnSeq);
        Wire.Str(o, r.PolicyHash);
        Wire.Str(o, r.HomeHubsHash);
        Wire.Str(o, r.NewController);
        Wire.Str(o, r.NewSubkey);
        Wire.Str(o, r.DeviceLabel);
        Wire.U64(o, r.OpenedAt);
        return [.. o];
    }

    public static string RequestHash(RecoveryRequest r) => Hash(RequestSigningBytes(r), r.Signature);

    /// <summary>What a passkey guardian signs: SHA-256 of the request's signing bytes.</summary>
    public static byte[] WebAuthnChallenge(RecoveryRequest r) => SHA256.HashData(RequestSigningBytes(r));

    public static byte[] AttestationSigningBytes(FactorAttestation a)
    {
        var o = Wire.Tag("wavvon/factor-attestation/v1");
        Wire.Str(o, a.IdentityId);
        Wire.Str(o, a.RequestHash);
        Wire.Str(o, a.FactorId);
        Wire.Str(o, a.Kind);
        Wire.Str(o, a.HubPubkey);
        Wire.U64(o, a.AttestedAt);
        return [.. o];
    }

    public static byte[] ApprovalSigningBytes(string identityId, string requestHash, string factorId, string salt, ulong approvedAt)
    {
        var o = Wire.Tag("wavvon/guardian-approval/v1");
        Wire.Str(o, identityId);
        Wire.Str(o, requestHash);
        Wire.Str(o, factorId);
        Wire.Str(o, salt);
        Wire.U64(o, approvedAt);
        return [.. o];
    }

    private static byte[] ApprovalSigningBytes(GuardianApproval a) =>
        ApprovalSigningBytes(a.IdentityId, a.RequestHash, a.FactorId, a.Salt, a.ApprovedAt);

    /// <summary>SHA-256(salt || friend id), both decoded from hex, as lowercase hex.</summary>
    public static string FriendCommitment(string saltHex, string friendIdHex)
    {
        var salt = Hex.TryDecode(saltHex);
        var friend = Hex.TryDecode(friendIdHex);
        if (salt is null || friend is null)
        {
            throw new ControlChainException("salt or friend id is not hex");
        }
        return Hex.Encode(SHA256.HashData([.. salt, .. friend]));
    }

    public static byte[] VouchSigningBytes(RecoveryVouch v)
    {
        var o = Wire.Tag("wavvon/recovery-vouch/v1");
        Wire.Str(o, v.HubPubkey);
        Wire.Str(o, v.RequestHash);
        Wire.SortedStrs(o, v.FactorIds ?? []);
        Wire.U64(o, v.OpenedAt);
        Wire.U64(o, v.VouchedAt);
        return [.. o];
    }

    /// <summary>What a recovery phrase key signs for a request (recovery-phrase-proof/v1).</summary>
    public static byte[] PhraseProofSigningBytes(string requestHash, string factorId)
    {
        var o = Wire.Tag("wavvon/recovery-phrase-proof/v1");
        Wire.Str(o, requestHash);
        Wire.Str(o, factorId);
        return [.. o];
    }

    /// <summary>The stable digest of one proof that the evidence hash binds, lowercase hex.</summary>
    private static string ProofDigest(FactorProof p)
    {
        var o = new List<byte>();
        switch (p.Kind)
        {
            case "phrase":
                o.Add(1);
                Wire.Str(o, Need(p.FactorId));
                Wire.Str(o, Need(p.Signature));
                break;
            case "totp" or "admin":
                var a = p.Attestation ?? throw new ControlChainException($"a {p.Kind} proof needs its attestation");
                o.Add(p.Kind == "totp" ? (byte)2 : (byte)3);
                Wire.Str(o, Hash(AttestationSigningBytes(a), a.Signature));
                break;
            case "passkey":
                var w = p.Assertion ?? throw new ControlChainException("a passkey proof needs its assertion");
                o.Add(4);
                Wire.Str(o, Need(p.FactorId));
                Wire.Str(o, Need(p.HubPubkey));
                Wire.Str(o, w.CredentialIdHex);
                Wire.Str(o, w.AuthenticatorDataHex);
                Wire.Str(o, w.ClientDataJson);
                Wire.Str(o, w.SignatureHex);
                break;
            case "friend":
                var g = p.Approval ?? throw new ControlChainException("a friend proof needs its approval");
                o.Add(5);
                Wire.Str(o, Need(p.FactorId));
                Wire.Str(o, Hash(ApprovalSigningBytes(g), g.Signature));
                break;
            default:
                throw new ControlChainException($"unknown proof kind \"{p.Kind}\"");
        }
        return Hex.Encode(SHA256.HashData([.. o]));
    }

    private static string Need(string? s) => s ?? throw new ControlChainException("malformed proof");

    /// <summary>SHA-256 over recovery-evidence/v1, the request, policy and vouch hashes and the sorted proof digests.</summary>
    public string Hash()
    {
        var o = Wire.Tag("wavvon/recovery-evidence/v1");
        Wire.Str(o, RequestHash(Request));
        Wire.Str(o, PolicyHash(Policy));
        Wire.Str(o, Hash(VouchSigningBytes(Vouch), Vouch.Signature));
        Wire.SortedStrs(o, Proofs.Select(ProofDigest));
        return Hex.Encode(SHA256.HashData([.. o]));
    }

    /// <summary>
    /// The rules every hub applies: at least two guardians, a threshold in 2..guardians, a wait of a
    /// day or more, well-formed guardian data, and no single home hub able to reach the threshold.
    /// </summary>
    public static void ValidatePolicy(RecoveryPolicy p)
    {
        var factors = p.Factors;
        if (factors.Count < 2)
        {
            throw new ControlChainException("a policy needs at least 2 guardians");
        }
        if (p.Threshold < 2 || p.Threshold > factors.Count)
        {
            throw new ControlChainException("the threshold must be between 2 and the number of guardians");
        }
        if (p.WaitSeconds < MinWaitSeconds)
        {
            throw new ControlChainException("the waiting period is at least one day");
        }
        var hubs = p.HomeHubs.Select(h => h.HubPubkey).ToList();
        if (hubs.Count == 0)
        {
            throw new ControlChainException("a policy names at least one home hub");
        }
        if (hubs.Distinct().Count() != hubs.Count || !hubs.All(Wire.IsPubkeyHex))
        {
            throw new ControlChainException("home hub keys must be distinct 64 hex strings");
        }
        var ids = new HashSet<string>();
        foreach (var f in factors)
        {
            if (string.IsNullOrEmpty(f.FactorId) || !ids.Add(f.FactorId))
            {
                throw new ControlChainException("factor ids must be distinct and non-empty");
            }
            ValidateFactor(f, hubs);
        }
        var totp = factors.Count(f => f.Kind == "totp");
        foreach (var h in p.HomeHubs)
        {
            var own = factors.Count(f => f.Kind == "admin" && f.AdminHub == h.HubPubkey);
            if (totp + own >= p.Threshold)
            {
                throw new ControlChainException($"home hub {h.Url} could reach the threshold alone");
            }
        }
    }

    private static void ValidateFactor(RecoveryFactor f, List<string> hubs)
    {
        var data = f.PublicData ?? [];
        if (f.Kind != "admin" && f.AdminHub is not null)
        {
            throw new ControlChainException("only an admin guardian names a hub");
        }
        switch (f.Kind)
        {
            case "phrase":
                if (data.Count != 2 || !data.All(Wire.IsPubkeyHex))
                {
                    throw new ControlChainException("a phrase guardian carries its two public keys");
                }
                break;
            case "totp":
                if (data.Count > 0)
                {
                    throw new ControlChainException("a TOTP guardian carries no public data");
                }
                break;
            case "passkey":
                if (data.Count == 0)
                {
                    throw new ControlChainException("a passkey guardian carries at least one credential");
                }
                var at = new HashSet<string>();
                foreach (var d in data)
                {
                    var c = PasskeyCredential.Parse(d);
                    if (!hubs.Contains(c.HubPubkey) || !at.Add(c.HubPubkey))
                    {
                        throw new ControlChainException("a passkey has one credential per home hub");
                    }
                }
                break;
            case "friend":
                if (data.Count != 1 || !Wire.IsPubkeyHex(data[0]))
                {
                    throw new ControlChainException("a friend guardian carries one commitment");
                }
                break;
            case "admin":
                if (f.AdminHub is null)
                {
                    throw new ControlChainException("an admin guardian names a home hub");
                }
                if (!hubs.Contains(f.AdminHub) || data.Count > 0)
                {
                    throw new ControlChainException("an admin guardian is the admin of one of the home hubs");
                }
                break;
            default:
                throw new ControlChainException($"unknown guardian kind \"{f.Kind}\"");
        }
    }

    /// <summary>
    /// Checks a recovery record's evidence against the chain it extends: the request signed by the new
    /// controller and matching the record, the policy live in the previous era and valid, the vouch
    /// from the hub the request ran at after the wait, and a proof for every vouched factor.
    /// </summary>
    /// <exception cref="ControlChainException">The evidence does not verify.</exception>
    public static void Verify(JsonElement raw, ControlRecord record, ControlChain prev)
    {
        RecoveryEvidence e;
        try
        {
            e = raw.Deserialize<RecoveryEvidence>(WavvonJson.Options) ?? throw new JsonException("null evidence");
        }
        catch (JsonException ex)
        {
            throw new ControlChainException("malformed recovery evidence", ex);
        }
        try
        {
            e.VerifyAgainst(record, prev);
        }
        catch (Exception ex) when (ex is NullReferenceException or ArgumentException or FormatException or OverflowException)
        {
            throw new ControlChainException("malformed recovery evidence", ex);
        }
    }

    private void VerifyAgainst(ControlRecord record, ControlChain prev)
    {
        if (Hash() != record.EvidenceHash)
        {
            throw new ControlChainException("evidence does not match the record's evidence_hash");
        }
        var req = Request;
        if (!Wire.VerifyHex(req.NewController, RequestSigningBytes(req), req.Signature))
        {
            throw new ControlChainException("the request is not signed by its new controller");
        }
        if (req.IdentityId != record.IdentityId || req.NewController != record.ControllerPubkey
            || req.NewSubkey != record.ControllerSubkey || req.BasedOnSeq != prev.Sequence)
        {
            throw new ControlChainException("request does not match the record");
        }
        var policyHash = PolicyHash(Policy);
        if (Policy.IdentityId != record.IdentityId || req.PolicyHash != policyHash)
        {
            throw new ControlChainException("policy is not the one the request was made against");
        }
        if (!record.CarriedRecords.Order(StringComparer.Ordinal).SequenceEqual(new[] { req.HomeHubsHash, policyHash }.Order(StringComparer.Ordinal)))
        {
            throw new ControlChainException("a recovery carries exactly the home hub list and the policy it used");
        }
        ValidatePolicy(Policy);
        if (!prev.AnchorsPolicy(policyHash))
        {
            throw new ControlChainException("the record it extends does not carry that policy");
        }
        if (!prev.SignedRecordIsLive(Policy.ControlSeq, PolicySigningBytes(Policy), Policy.Signature))
        {
            throw new ControlChainException("the recovery policy is not live in the previous era");
        }
        var requestHash = RequestHash(req);
        var v = Vouch;
        if (!Policy.HomeHubs.Any(h => h.HubPubkey == v.HubPubkey) || v.HubPubkey != req.RunningHub)
        {
            throw new ControlChainException("the vouch is not from the hub the request ran at");
        }
        if (!Wire.VerifyHex(v.HubPubkey, VouchSigningBytes(v), v.Signature))
        {
            throw new ControlChainException("the vouch is not signed by its hub");
        }
        if (v.RequestHash != requestHash || v.OpenedAt != req.OpenedAt)
        {
            throw new ControlChainException("vouch is for another request");
        }
        var waitEnds = v.OpenedAt > ulong.MaxValue - Policy.WaitSeconds ? ulong.MaxValue : v.OpenedAt + Policy.WaitSeconds;
        if (v.VouchedAt < waitEnds || record.IssuedAt < v.VouchedAt)
        {
            throw new ControlChainException("the waiting period had not elapsed");
        }
        var vouched = v.FactorIds;
        if (vouched.Distinct().Count() != vouched.Count || vouched.Count < Policy.Threshold)
        {
            throw new ControlChainException("the vouch names fewer than K distinct factors");
        }
        var proven = new HashSet<string>();
        foreach (var p in Proofs)
        {
            if (!proven.Add(p.ProvenFactorId))
            {
                throw new ControlChainException("two proofs for one factor");
            }
            VerifyProof(p, requestHash, v.HubPubkey);
        }
        if (!vouched.All(proven.Contains))
        {
            throw new ControlChainException("a vouched factor has no proof");
        }
    }

    private void VerifyProof(FactorProof p, string requestHash, string vouchingHub)
    {
        var f = Policy.Factors.FirstOrDefault(x => x.FactorId == p.ProvenFactorId)
            ?? throw new ControlChainException("proof for a factor not in the policy");
        if (f.Kind != p.Kind)
        {
            throw new ControlChainException("proof kind does not match the factor");
        }
        switch (p.Kind)
        {
            case "phrase":
                if (!Wire.VerifyHex(f.PublicData[0], PhraseProofSigningBytes(requestHash, Need(p.FactorId)), p.Signature))
                {
                    throw new ControlChainException("the phrase proof does not verify");
                }
                break;
            case "totp" or "admin":
                var a = p.Attestation!;
                var hub = p.Kind == "totp" ? vouchingHub : f.AdminHub ?? "";
                if (a.Kind != p.Kind || a.RequestHash != requestHash || a.IdentityId != Request.IdentityId || a.HubPubkey != hub)
                {
                    throw new ControlChainException("attestation is for another request or another hub");
                }
                if (!Wire.VerifyHex(a.HubPubkey, AttestationSigningBytes(a), a.Signature))
                {
                    throw new ControlChainException("the attestation is not signed by its hub");
                }
                break;
            case "passkey":
                foreach (var d in f.PublicData)
                {
                    PasskeyCredential c;
                    try
                    {
                        c = PasskeyCredential.Parse(d);
                    }
                    catch (ControlChainException)
                    {
                        continue;
                    }
                    if (c.HubPubkey == p.HubPubkey)
                    {
                        WebAuthn.VerifyAssertion(c, WebAuthnChallenge(Request), p.Assertion);
                        return;
                    }
                }
                throw new ControlChainException("no credential registered at that hub");
            case "friend":
                var g = p.Approval!;
                if (g.IdentityId != Request.IdentityId || g.RequestHash != requestHash || g.FactorId != f.FactorId)
                {
                    throw new ControlChainException("approval is for another request");
                }
                VerifyApproval(g, f.PublicData[0]);
                break;
            default:
                throw new ControlChainException($"unknown proof kind \"{p.Kind}\"");
        }
    }

    private static void VerifyApproval(GuardianApproval a, string commitment)
    {
        var cert = a.SignerCert ?? throw new ControlChainException("the approval carries no cert");
        var friend = cert.IdentityId;
        if (FriendCommitment(a.Salt, friend) != commitment)
        {
            throw new ControlChainException("the approval does not match the guardian commitment");
        }
        if (cert.SubkeyPubkey != a.SignerPubkey)
        {
            throw new ControlChainException("the cert is not the signer's");
        }
        ControlChain.Verify(friend, a.SignerChain ?? []).VerifyCert(cert);
        if (!Wire.VerifyHex(a.SignerPubkey, ApprovalSigningBytes(a), a.Signature))
        {
            throw new ControlChainException("the approval is not signed by the friend's device");
        }
    }
}

/// <summary>One passkey registered at one home hub, as a policy's public data names it.</summary>
internal sealed record PasskeyCredential(string HubPubkey, string RpId, string CredentialIdHex, int Alg, string PublicKeyHex)
{
    /// <summary><c>hub_pubkey|rp_id|credential_id_hex|alg|public_key_hex</c>.</summary>
    public string Datum() => string.Join('|', HubPubkey, RpId, CredentialIdHex, Alg.ToString(System.Globalization.CultureInfo.InvariantCulture), PublicKeyHex);

    public static PasskeyCredential Parse(string datum)
    {
        var parts = datum.Split('|');
        if (parts.Length != 5)
        {
            throw new ControlChainException("a passkey datum has five parts");
        }
        if (!int.TryParse(parts[3], System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var alg))
        {
            throw new ControlChainException("alg is not an integer");
        }
        return new PasskeyCredential(parts[0], parts[1], parts[2], alg, parts[4]);
    }
}

/// <summary>WebAuthn assertion checks: ES256, RS256 and EdDSA over a SubjectPublicKeyInfo DER.</summary>
internal static class WebAuthn
{
    public const int Es256 = -7;
    public const int EdDsa = -8;
    public const int Rs256 = -257;

    /// <summary>The ceremony ran on a page served from rp_id or a subdomain, over https (or http on localhost).</summary>
    private static bool OriginMatchesRp(string origin, string rpId)
    {
        var sep = origin.IndexOf("://", StringComparison.Ordinal);
        if (sep < 0)
        {
            return false;
        }
        var scheme = origin[..sep];
        var host = origin[(sep + 3)..].Split('/', 2)[0].Split(':', 2)[0];
        var schemeOk = scheme == "https" || (scheme == "http" && host == "localhost");
        return schemeOk && rpId.Length > 0 && (host == rpId || host.EndsWith("." + rpId, StringComparison.Ordinal));
    }

    /// <summary>
    /// Checks an assertion against one registered credential: the client data names this challenge
    /// and a page of the relying party, the authenticator data is for the relying party with the user
    /// present, and the signature over authenticatorData || SHA-256(clientDataJSON) verifies.
    /// </summary>
    /// <exception cref="ControlChainException">It does not.</exception>
    public static void VerifyAssertion(PasskeyCredential cred, byte[] challenge, WebAuthnAssertion? assertion)
    {
        if (assertion is null || assertion.CredentialIdHex != cred.CredentialIdHex)
        {
            throw new ControlChainException("assertion is for another credential");
        }
        string type, challengeText, origin;
        try
        {
            using var doc = JsonDocument.Parse(assertion.ClientDataJson);
            var root = doc.RootElement;
            string Field(string name) =>
                root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
            type = Field("type");
            challengeText = Field("challenge");
            origin = Field("origin");
        }
        catch (JsonException e)
        {
            throw new ControlChainException("clientDataJSON is not valid JSON", e);
        }
        if (type != "webauthn.get")
        {
            throw new ControlChainException("clientData type is not webauthn.get");
        }
        byte[] got;
        try
        {
            got = Base64Url.Decode(challengeText.TrimEnd('='));
        }
        catch (FormatException e)
        {
            throw new ControlChainException("challenge is not base64url", e);
        }
        if (!got.AsSpan().SequenceEqual(challenge))
        {
            throw new ControlChainException("challenge does not match the request");
        }
        if (!OriginMatchesRp(origin, cred.RpId))
        {
            throw new ControlChainException("origin is not the relying party");
        }
        var authData = Hex.TryDecode(assertion.AuthenticatorDataHex);
        var sig = Hex.TryDecode(assertion.SignatureHex);
        var spki = Hex.TryDecode(cred.PublicKeyHex);
        if (authData is null || sig is null || spki is null)
        {
            throw new ControlChainException("assertion fields are not hex");
        }
        if (authData.Length < 37)
        {
            throw new ControlChainException("authenticator data is too short");
        }
        if (!authData.AsSpan(0, 32).SequenceEqual(SHA256.HashData(Encoding.UTF8.GetBytes(cred.RpId))))
        {
            throw new ControlChainException("rpIdHash is not the relying party's");
        }
        if ((authData[32] & 0x01) == 0)
        {
            throw new ControlChainException("user presence flag not set");
        }
        byte[] signed = [.. authData, .. SHA256.HashData(Encoding.UTF8.GetBytes(assertion.ClientDataJson))];
        bool ok;
        try
        {
            ok = cred.Alg switch
            {
                Es256 => VerifyEs256(spki, signed, sig),
                Rs256 => VerifyRs256(spki, signed, sig),
                EdDsa => VerifyEdDsa(spki, signed, sig),
                _ => throw new ControlChainException($"unsupported algorithm {cred.Alg}"),
            };
        }
        catch (CryptographicException e)
        {
            throw new ControlChainException("public key is not a SubjectPublicKeyInfo", e);
        }
        if (!ok)
        {
            throw new ControlChainException("the assertion's signature does not verify");
        }
    }

    private static bool VerifyEs256(byte[] spki, byte[] signed, byte[] sig)
    {
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(spki, out _);
        return key.KeySize == 256 && key.VerifyData(signed, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static bool VerifyRs256(byte[] spki, byte[] signed, byte[] sig)
    {
        using var key = RSA.Create();
        key.ImportSubjectPublicKeyInfo(spki, out _);
        return key.VerifyData(signed, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private static bool VerifyEdDsa(byte[] spki, byte[] signed, byte[] sig) =>
        NSec.Cryptography.PublicKey.TryImport(SignatureAlgorithm.Ed25519, spki, KeyBlobFormat.PkixPublicKey, out var key)
            ? key is not null && SignatureAlgorithm.Ed25519.Verify(key, signed, sig)
            : throw new CryptographicException("not an Ed25519 SubjectPublicKeyInfo");
}
