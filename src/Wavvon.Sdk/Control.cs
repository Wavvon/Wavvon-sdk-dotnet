using System.Text.Json;

namespace Wavvon.Sdk;

// The control chain (identity-control.md §4-6): signed, sequence-numbered, hash-linked records
// that say which controller key acts for an identity id. The id is the public half of a one-time
// genesis key that signs record 0 and is then destroyed. A port of Wavvon-server
// crates/identity/src/control.rs, pinned by the control_genesis, control_transfer and
// control_recovery vectors.

/// <summary>The kinds of control record.</summary>
public static class ControlKind
{
    /// <summary>Record 0, signed by the genesis key.</summary>
    public const string Genesis = "genesis";

    /// <summary>The master role handed to another device, signed by the outgoing controller.</summary>
    public const string Transfer = "transfer";

    /// <summary>A recovery, signed by the incoming controller and carrying its evidence.</summary>
    public const string Recovery = "recovery";
}

/// <summary>One record of an identity's control chain, in the hub's JSON shape.</summary>
public sealed record ControlRecord
{
    /// <summary>The identity id: the genesis public key.</summary>
    public required string IdentityId { get; init; }

    /// <summary>0 for genesis, then +1 per record.</summary>
    public required ulong Sequence { get; init; }

    /// <summary>The previous record's hash; empty for genesis.</summary>
    public string PrevHash { get; init; } = "";

    /// <summary>A <see cref="ControlKind"/> value.</summary>
    public required string Kind { get; init; }

    /// <summary>The controller key of the era this record opens.</summary>
    public required string ControllerPubkey { get; init; }

    /// <summary>The master device's subkey in that era.</summary>
    public required string ControllerSubkey { get; init; }

    /// <summary>Device subkeys of the previous era that stay linked (transfer only).</summary>
    public IReadOnlyList<string> CarriedSubkeys { get; init; } = [];

    /// <summary>Hashes of signed records of the previous era that stay alive.</summary>
    public IReadOnlyList<string> CarriedRecords { get; init; } = [];

    /// <summary>Unix seconds.</summary>
    public required ulong IssuedAt { get; init; }

    /// <summary>The hash of <see cref="Evidence"/> (recovery only); empty otherwise.</summary>
    public string EvidenceHash { get; init; } = "";

    /// <summary>The Ed25519 signature, hex.</summary>
    public required string Signature { get; init; }

    /// <summary>A recovery's evidence, as served: not signed, bound by <see cref="EvidenceHash"/>.</summary>
    public JsonElement? Evidence { get; init; }
}

/// <summary>
/// A verified control chain: record <c>i</c> has sequence <c>i</c>. Build one with
/// <see cref="Verify"/>; it never changes afterwards.
/// </summary>
public sealed class ControlChain
{
    private readonly List<ControlRecord> _records;
    private readonly List<string> _hashes;

    private ControlChain(string identityId, ControlRecord genesis)
    {
        IdentityId = identityId;
        _records = [genesis];
        _hashes = [RecordHash(genesis)];
    }

    /// <summary>The identity id.</summary>
    public string IdentityId { get; }

    /// <summary>The records, genesis first.</summary>
    public IReadOnlyList<ControlRecord> Records => _records;

    /// <summary>The last record.</summary>
    public ControlRecord Head => _records[^1];

    /// <summary>The identity's control sequence: the head's.</summary>
    public ulong Sequence => (ulong)(_records.Count - 1);

    /// <summary>The head's record hash, lowercase hex.</summary>
    public string HeadHash => _hashes[^1];

    /// <summary>The controller key of the head's era.</summary>
    public string HeadController => Head.ControllerPubkey;

    /// <summary>The master device's subkey at the head.</summary>
    public string MasterSubkey => Head.ControllerSubkey;

    /// <summary>The sequence of the last recovery record, 0 when there is none.</summary>
    public ulong LastRecovery => _records.LastOrDefault(r => r.Kind == ControlKind.Recovery)?.Sequence ?? 0;

    /// <summary>The record hash at <paramref name="sequence"/>.</summary>
    public string HashAt(ulong sequence) => _hashes[checked((int)sequence)];

    /// <summary>The controller key of the era that began at record <paramref name="sequence"/>, or <see langword="null"/>.</summary>
    public string? ControllerAt(ulong sequence) => sequence < (ulong)_records.Count ? _records[(int)sequence].ControllerPubkey : null;

    /// <summary>
    /// Checks a device cert: for this identity, signed by the controller of its era, live at the head
    /// (signed in the head's era, or its subkey carried by the head). Its expiry is the caller's.
    /// </summary>
    /// <exception cref="ControlChainException">The cert is not live under this chain.</exception>
    public void VerifyCert(SubkeyCert? cert)
    {
        if (cert is null || cert.IdentityId != IdentityId)
        {
            throw new ControlChainException("cert is for another identity");
        }
        if (cert.SubkeyPubkey is null || cert.DeviceLabel is null || cert.Signature is null)
        {
            throw new ControlChainException("malformed cert");
        }
        if (!ControllerSigned(cert.ControlSeq, Wire.CertSigningBytes(cert), cert.Signature))
        {
            throw new ControlChainException("cert is not signed by its era's controller");
        }
        if (!IsLiveSubkey(cert.ControlSeq, cert.SubkeyPubkey))
        {
            throw new ControlChainException("cert is from an older era and the head does not carry it");
        }
    }

    /// <summary><see cref="VerifyCert"/> as a bool.</summary>
    public bool CertIsLive(SubkeyCert? cert)
    {
        try
        {
            VerifyCert(cert);
            return true;
        }
        catch (ControlChainException)
        {
            return false;
        }
    }

    internal bool ControllerSigned(ulong controlSeq, byte[] signingBytes, string? signatureHex) =>
        ControllerAt(controlSeq) is { } controller && Wire.VerifyHex(controller, signingBytes, signatureHex);

    /// <summary>The era rule for a signed record that is not a subkey: signed in the head's era, or carried by the head.</summary>
    internal bool IsLiveRecord(ulong controlSeq, string recordHash) => controlSeq == Sequence || Head.CarriedRecords.Contains(recordHash);

    internal bool IsLiveSubkey(ulong controlSeq, string subkey) => controlSeq == Sequence || Head.CarriedSubkeys.Contains(subkey);

    /// <summary>Whether the head carries this policy: only then can a recovery that extends it use it.</summary>
    internal bool AnchorsPolicy(string policyHash) => Head.CarriedRecords.Contains(policyHash);

    /// <summary>A record signed by the controller of <paramref name="controlSeq"/> that is live at the head.</summary>
    internal bool SignedRecordIsLive(ulong controlSeq, byte[] signingBytes, string? signatureHex)
    {
        if (signatureHex is null || !ControllerSigned(controlSeq, signingBytes, signatureHex))
        {
            return false;
        }
        return IsLiveRecord(controlSeq, Wire.SignedRecordHash(signingBytes, signatureHex));
    }

    /// <summary>
    /// Verifies a whole chain: genesis against the id, each prev_hash, each transfer against the
    /// previous controller, each recovery against its evidence.
    /// </summary>
    /// <exception cref="ControlChainException">The chain does not verify.</exception>
    public static ControlChain Verify(string identityId, IEnumerable<ControlRecord> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var rs = records.Select(Normalize).ToList();
        if (rs.Count == 0)
        {
            throw new ControlChainException("an empty chain");
        }
        var g = rs[0];
        if (g.Kind != ControlKind.Genesis || g.Sequence != 0 || g.PrevHash.Length > 0 || g.CarriedSubkeys.Count > 0
            || g.CarriedRecords.Count > 0 || g.EvidenceHash.Length > 0 || g.Evidence is not null)
        {
            throw new ControlChainException("malformed genesis record");
        }
        if (!Wire.IsPubkeyHex(g.IdentityId) || !Wire.IsPubkeyHex(g.ControllerPubkey) || !Wire.IsPubkeyHex(g.ControllerSubkey))
        {
            throw new ControlChainException("genesis keys must be 64 lowercase hex characters");
        }
        if (g.ControllerPubkey == g.IdentityId)
        {
            throw new ControlChainException("the controller key must not be the genesis key");
        }
        if (!Wire.VerifyHex(g.IdentityId, SigningBytes(g), g.Signature))
        {
            throw new ControlChainException("genesis is not signed by the identity id");
        }
        if (g.IdentityId != identityId)
        {
            throw new ControlChainException("chain is for another identity");
        }
        var chain = new ControlChain(identityId, g);
        foreach (var r in rs.Skip(1))
        {
            chain.Push(r);
        }
        return chain;
    }

    private void Push(ControlRecord r)
    {
        var head = Head;
        if (r.IdentityId != IdentityId)
        {
            throw new ControlChainException("record is for another identity");
        }
        if (r.Sequence != head.Sequence + 1)
        {
            throw new ControlChainException($"record {r.Sequence} does not follow {head.Sequence}");
        }
        if (r.PrevHash != HeadHash)
        {
            throw new ControlChainException("prev_hash does not match the head");
        }
        if (!Wire.IsPubkeyHex(r.ControllerPubkey) || !Wire.IsPubkeyHex(r.ControllerSubkey))
        {
            throw new ControlChainException("keys must be 64 lowercase hex characters");
        }
        if (_records.Any(x => x.ControllerPubkey == r.ControllerPubkey))
        {
            throw new ControlChainException("a controller key is never reused");
        }
        var sb = SigningBytes(r);
        switch (r.Kind)
        {
            case ControlKind.Genesis:
                throw new ControlChainException("genesis is only record 0");
            case ControlKind.Transfer:
                if (r.EvidenceHash.Length > 0 || r.Evidence is not null)
                {
                    throw new ControlChainException("a transfer carries no evidence");
                }
                if (!Wire.VerifyHex(head.ControllerPubkey, sb, r.Signature))
                {
                    throw new ControlChainException("transfer is not signed by the outgoing controller");
                }
                if (!r.CarriedSubkeys.Contains(r.ControllerSubkey) || !r.CarriedSubkeys.Contains(head.ControllerSubkey))
                {
                    throw new ControlChainException("a transfer keeps the new and the old master device linked");
                }
                break;
            case ControlKind.Recovery:
                if (r.CarriedSubkeys.Count > 0)
                {
                    throw new ControlChainException("a recovery carries no subkeys");
                }
                if (!Wire.VerifyHex(r.ControllerPubkey, sb, r.Signature))
                {
                    throw new ControlChainException("recovery is not signed by the incoming controller");
                }
                if (r.Evidence is not { } evidence)
                {
                    throw new ControlChainException("a recovery needs its evidence");
                }
                RecoveryEvidence.Verify(evidence, r, this);
                break;
            default:
                throw new ControlChainException($"unknown record kind \"{r.Kind}\"");
        }
        _records.Add(r);
        _hashes.Add(RecordHash(r));
    }

    /// <summary>A copy with every optional field filled in; a missing required one is a <see cref="ControlChainException"/>.</summary>
    private static ControlRecord Normalize(ControlRecord r)
    {
        if (r is null || r.IdentityId is null || r.Kind is null || r.ControllerPubkey is null || r.ControllerSubkey is null || r.Signature is null)
        {
            throw new ControlChainException("a control record misses a field");
        }
        return r with
        {
            PrevHash = r.PrevHash ?? "",
            CarriedSubkeys = [.. r.CarriedSubkeys ?? []],
            CarriedRecords = [.. r.CarriedRecords ?? []],
            EvidenceHash = r.EvidenceHash ?? "",
            Evidence = r.Evidence is { ValueKind: JsonValueKind.Null or JsonValueKind.Undefined } ? null : r.Evidence,
        };
    }

    /// <summary>The signing input of a control record (identity-control/v1). The evidence is not signed: its hash is.</summary>
    internal static byte[] SigningBytes(ControlRecord r)
    {
        var o = Wire.Tag("wavvon/identity-control/v1");
        Wire.Str(o, r.IdentityId);
        Wire.U64(o, r.Sequence);
        Wire.Str(o, r.PrevHash ?? "");
        Wire.Str(o, r.Kind);
        Wire.Str(o, r.ControllerPubkey);
        Wire.Str(o, r.ControllerSubkey);
        Wire.SortedStrs(o, r.CarriedSubkeys ?? []);
        Wire.SortedStrs(o, r.CarriedRecords ?? []);
        Wire.U64(o, r.IssuedAt);
        Wire.Str(o, r.EvidenceHash ?? "");
        return [.. o];
    }

    /// <summary>SHA-256(signing bytes || signature), lowercase hex: the next record's prev_hash.</summary>
    internal static string RecordHash(ControlRecord r)
    {
        try
        {
            return Wire.SignedRecordHash(SigningBytes(r), r.Signature);
        }
        catch (FormatException e)
        {
            throw new ControlChainException("signature is not hex", e);
        }
    }

    /// <summary>Record 0 of a new identity, signed by the genesis key.</summary>
    internal static ControlRecord Genesis(Identity genesis, string controllerPubkey, string controllerSubkey, ulong issuedAt)
    {
        var r = new ControlRecord
        {
            IdentityId = genesis.PublicKey,
            Sequence = 0,
            Kind = ControlKind.Genesis,
            ControllerPubkey = controllerPubkey,
            ControllerSubkey = controllerSubkey,
            IssuedAt = issuedAt,
            Signature = "",
        };
        return r with { Signature = Hex.Encode(genesis.Sign(SigningBytes(r))) };
    }

    /// <summary>
    /// The fork rule (identity-control.md §6): a recovery wins over a transfer, the lower
    /// record hash decides between two recoveries, and two transfers are an identity conflict. Both
    /// must extend the same head.
    /// </summary>
    internal static ForkOutcome ForkWinner(ControlRecord a, ControlRecord b)
    {
        if (a.IdentityId != b.IdentityId || a.Sequence != b.Sequence || (a.PrevHash ?? "") != (b.PrevHash ?? ""))
        {
            throw new ControlChainException("records do not extend the same head");
        }
        var ha = RecordHash(a);
        var hb = RecordHash(b);
        if (ha == hb)
        {
            return ForkOutcome.Same;
        }
        if (a.Kind != ControlKind.Recovery && b.Kind != ControlKind.Recovery)
        {
            return ForkOutcome.Conflict;
        }
        if (a.Kind != b.Kind)
        {
            return a.Kind == ControlKind.Recovery ? ForkOutcome.KeepFirst : ForkOutcome.KeepSecond;
        }
        return string.CompareOrdinal(ha, hb) < 0 ? ForkOutcome.KeepFirst : ForkOutcome.KeepSecond;
    }

    /// <summary>
    /// Compares two verified chains of one identity (identity-control.md §6). A fetched chain that is
    /// a strict prefix of the known one is a rollback; two transfers off one record are a conflict.
    /// </summary>
    /// <exception cref="ControlRollbackException">The fetched chain is below the known one.</exception>
    /// <exception cref="IdentityConflictException">Two transfers extend the same record.</exception>
    internal static ChainComparison Compare(ControlChain known, ControlChain fetched, string hubUrl = "")
    {
        if (known.IdentityId != fetched.IdentityId)
        {
            throw new ControlChainException("chain is for another identity");
        }
        var common = Math.Min(known.Sequence, fetched.Sequence);
        for (ulong i = 0; i <= common; i++)
        {
            var ha = known.HashAt(i);
            var hb = fetched.HashAt(i);
            if (ha == hb)
            {
                continue;
            }
            return ForkWinner(known._records[(int)i], fetched._records[(int)i]) switch
            {
                ForkOutcome.Conflict => throw new IdentityConflictException(known.IdentityId, ha, hb),
                ForkOutcome.KeepSecond => new ChainComparison(ChainVerdict.Replaced, i),
                _ => new ChainComparison(ChainVerdict.Loses, i),
            };
        }
        if (fetched.Sequence < known.Sequence)
        {
            throw new ControlRollbackException(known.IdentityId, known.Sequence, fetched.Sequence, hubUrl);
        }
        return new ChainComparison(fetched.Sequence > known.Sequence ? ChainVerdict.Advances : ChainVerdict.Same, 0);
    }
}

internal enum ForkOutcome
{
    Same,
    KeepFirst,
    KeepSecond,
    Conflict,
}

internal enum ChainVerdict
{
    Same,
    Advances,
    Replaced,
    Loses,
}

internal readonly record struct ChainComparison(ChainVerdict Verdict, ulong At);
