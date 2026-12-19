using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Wavvon.Sdk;

/// <summary>
/// A device's certificate (wire-format.md, SubkeyCert v2): the controller of era
/// <see cref="ControlSeq"/> links <see cref="SubkeyPubkey"/> to <see cref="IdentityId"/>.
/// </summary>
public sealed record SubkeyCert
{
    /// <summary>The identity the subkey belongs to.</summary>
    public required string IdentityId { get; init; }

    /// <summary>The era whose controller signed the cert.</summary>
    public required ulong ControlSeq { get; init; }

    /// <summary>The device subkey, lowercase hex.</summary>
    public required string SubkeyPubkey { get; init; }

    /// <summary>The device's name.</summary>
    public required string DeviceLabel { get; init; }

    /// <summary>Unix seconds.</summary>
    public required ulong IssuedAt { get; init; }

    /// <summary>When the cert stops being good, Unix seconds; <see langword="null"/> for never.</summary>
    public ulong? NotAfter { get; init; }

    /// <summary>Hubs to try when the home hubs are unreachable.</summary>
    public IReadOnlyList<string> FallbackHubs { get; init; } = [];

    /// <summary>The controller's Ed25519 signature, hex.</summary>
    public required string Signature { get; init; }
}

/// <summary>
/// A device's X25519 key, signed by its subkey (wire-format.md, DeviceKeyRecord, tag
/// <c>wavvon/device-dh-key/v1</c>). Voice keys are wrapped to it.
/// </summary>
public sealed record DeviceKeyRecord
{
    /// <summary>The identity the device belongs to.</summary>
    public required string IdentityId { get; init; }

    /// <summary>16 random bytes, 32 lowercase hex characters.</summary>
    public required string DeviceId { get; init; }

    /// <summary>The subkey that signed the record; <see cref="SignerCert"/> links it to the identity.</summary>
    public required string SignerPubkey { get; init; }

    /// <summary>The device's X25519 public key, lowercase hex.</summary>
    public required string DhPubkeyHex { get; init; }

    /// <summary>The device's name.</summary>
    public required string Label { get; init; }

    /// <summary>Unix seconds.</summary>
    public required ulong IssuedAt { get; init; }

    /// <summary>The signer's cert.</summary>
    public required SubkeyCert SignerCert { get; init; }

    /// <summary>The subkey's Ed25519 signature, hex.</summary>
    public required string Signature { get; init; }
}

/// <summary>
/// The hubs an identity names as its home, in order of preference (wire-format.md, HomeHubList v2),
/// signed by the controller of era <see cref="ControlSeq"/>.
/// </summary>
public sealed record HomeHubList
{
    /// <summary>The identity.</summary>
    public required string IdentityId { get; init; }

    /// <summary>The era whose controller signed the list.</summary>
    public required ulong ControlSeq { get; init; }

    /// <summary>The hub URLs.</summary>
    public required IReadOnlyList<string> Hubs { get; init; }

    /// <summary>Unix seconds.</summary>
    public required ulong IssuedAt { get; init; }

    /// <summary>Grows with every new list; a hub keeps the highest.</summary>
    public required ulong Sequence { get; init; }

    /// <summary>The controller's Ed25519 signature, hex.</summary>
    public required string Signature { get; init; }
}

/// <summary>
/// Signing bytes of the identity records (wire-format.md, identity-control.md §8), each pinned by
/// a vector in Wavvon-server's wire-vectors.json, and their checks against a control chain.
/// </summary>
internal static class Wire
{
    private const int MaxLabel = 256;

    public static void U32(List<byte> o, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        o.AddRange(b);
    }

    public static void U64(List<byte> o, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
        o.AddRange(b);
    }

    public static void Str(List<byte> o, string s)
    {
        var b = Encoding.UTF8.GetBytes(s);
        U32(o, (uint)b.Length);
        o.AddRange(b);
    }

    public static void Strs(List<byte> o, IEnumerable<string> items)
    {
        var list = items.ToList();
        U32(o, (uint)list.Count);
        foreach (var s in list)
        {
            Str(o, s);
        }
    }

    /// <summary>Sorted by UTF-8 bytes, as Rust sorts strings.</summary>
    public static void SortedStrs(List<byte> o, IEnumerable<string> items) => Strs(o, items.Order(StringComparer.Ordinal));

    public static List<byte> Tag(string tag) => [.. Encoding.UTF8.GetBytes(tag + "\0")];

    /// <summary>How chained and carried records are named: hex SHA-256 of the signing bytes and the 64 signature bytes.</summary>
    /// <exception cref="FormatException">The signature is not hex.</exception>
    public static string SignedRecordHash(byte[] signingBytes, string signatureHex) =>
        Hex.Encode(SHA256.HashData([.. signingBytes, .. Hex.Decode(signatureHex, "the signature")]));

    public static bool VerifyHex(string publicKeyHex, byte[] message, string? signatureHex) =>
        signatureHex is not null && Hex.TryDecode(signatureHex) is { } sig && Identity.Verify(publicKeyHex, message, sig);

    /// <summary>64 lowercase hex characters.</summary>
    public static bool IsPubkeyHex(string? s) => s is { Length: 64 } && s.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    /// <summary>A device id is 16 random bytes as 32 lowercase hex characters.</summary>
    public static bool IsDeviceId(string? s) => s is { Length: 32 } && s.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    /// <summary>What the controller of era <c>control_seq</c> signs to link a device subkey (subkey-cert/v2).</summary>
    public static byte[] CertSigningBytes(SubkeyCert c)
    {
        var o = Tag("wavvon/subkey-cert/v2");
        Str(o, c.IdentityId);
        U64(o, c.ControlSeq);
        Str(o, c.SubkeyPubkey);
        Str(o, c.DeviceLabel);
        U64(o, c.IssuedAt);
        if (c.NotAfter is { } notAfter)
        {
            o.Add(1);
            U64(o, notAfter);
        }
        else
        {
            o.Add(0);
        }
        Strs(o, c.FallbackHubs ?? []);
        return [.. o];
    }

    /// <summary>What a device's subkey signs to publish its X25519 key (device-dh-key/v1).</summary>
    public static byte[] DeviceKeySigningBytes(string identityId, string deviceId, string signer, string dhPubkeyHex, string label, ulong issuedAt)
    {
        var o = Tag("wavvon/device-dh-key/v1");
        Str(o, identityId);
        Str(o, deviceId);
        Str(o, signer);
        Str(o, dhPubkeyHex);
        Str(o, label);
        U64(o, issuedAt);
        return [.. o];
    }

    /// <summary>The home hub list's signing input (home-hub-list/v2).</summary>
    public static byte[] HomeHubListSigningBytes(string identityId, ulong controlSeq, IEnumerable<string> hubs, ulong issuedAt, ulong sequence)
    {
        var o = Tag("wavvon/home-hub-list/v2");
        Str(o, identityId);
        U64(o, controlSeq);
        Strs(o, hubs);
        U64(o, issuedAt);
        U64(o, sequence);
        return [.. o];
    }

    public static byte[] HomeHubListSigningBytes(HomeHubList l) =>
        HomeHubListSigningBytes(l.IdentityId, l.ControlSeq, l.Hubs, l.IssuedAt, l.Sequence);

    /// <summary>The hash a control record carries to keep a home hub list alive.</summary>
    public static string HomeHubListHash(HomeHubList l) => SignedRecordHash(HomeHubListSigningBytes(l), l.Signature);

    public static SubkeyCert BuildCert(Func<byte[], byte[]> controller, string identityId, ulong controlSeq, string subkey, string label, ulong issuedAt)
    {
        var cert = new SubkeyCert
        {
            IdentityId = identityId,
            ControlSeq = controlSeq,
            SubkeyPubkey = subkey,
            DeviceLabel = label,
            IssuedAt = issuedAt,
            Signature = "",
        };
        return cert with { Signature = Hex.Encode(controller(CertSigningBytes(cert))) };
    }

    public static DeviceKeyRecord BuildDeviceKeyRecord(Identity device, SubkeyCert cert, string deviceId, string dhPubkeyHex, string label, ulong issuedAt)
    {
        var bytes = DeviceKeySigningBytes(cert.IdentityId, deviceId, device.PublicKey, dhPubkeyHex, label, issuedAt);
        return new DeviceKeyRecord
        {
            IdentityId = cert.IdentityId,
            DeviceId = deviceId,
            SignerPubkey = device.PublicKey,
            DhPubkeyHex = dhPubkeyHex,
            Label = label,
            IssuedAt = issuedAt,
            SignerCert = cert,
            Signature = Hex.Encode(device.Sign(bytes)),
        };
    }

    public static HomeHubList BuildHomeHubList(Func<byte[], byte[]> controller, string identityId, ulong controlSeq, IReadOnlyList<string> hubs, ulong issuedAt, ulong sequence) =>
        new()
        {
            IdentityId = identityId,
            ControlSeq = controlSeq,
            Hubs = hubs,
            IssuedAt = issuedAt,
            Sequence = sequence,
            Signature = Hex.Encode(controller(HomeHubListSigningBytes(identityId, controlSeq, hubs, issuedAt, sequence))),
        };

    /// <summary>
    /// The record's shape, its cert against the chain (signature and era), the record against the
    /// cert's subkey and, with <paramref name="now"/>, the cert's expiry. A revocation of the subkey is
    /// the caller's to apply.
    /// </summary>
    public static bool VerifyDeviceKeyRecord(DeviceKeyRecord? r, ControlChain? chain, ulong? now = null)
    {
        if (r is null || chain is null || r.SignerCert is not { } cert || r.DhPubkeyHex is not { } dh)
        {
            return false;
        }
        if (!IsDeviceId(r.DeviceId) || !IsPubkeyHex(dh) || r.Label is null || Encoding.UTF8.GetByteCount(r.Label) > MaxLabel)
        {
            return false;
        }
        if (cert.IdentityId != r.IdentityId || cert.SubkeyPubkey != r.SignerPubkey)
        {
            return false;
        }
        if (chain.IdentityId != r.IdentityId || !chain.CertIsLive(cert))
        {
            return false;
        }
        if (now is { } t && cert.NotAfter is { } notAfter && t >= notAfter)
        {
            return false;
        }
        return VerifyHex(r.SignerPubkey, DeviceKeySigningBytes(r.IdentityId, r.DeviceId, r.SignerPubkey, dh, r.Label, r.IssuedAt), r.Signature);
    }

    /// <summary>Signed by the controller of its era and live at the chain's head.</summary>
    public static bool VerifyHomeHubList(HomeHubList? l, ControlChain? chain)
    {
        if (l?.Hubs is null || chain is null || l.IdentityId != chain.IdentityId)
        {
            return false;
        }
        try
        {
            return chain.SignedRecordIsLive(l.ControlSeq, HomeHubListSigningBytes(l), l.Signature);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
