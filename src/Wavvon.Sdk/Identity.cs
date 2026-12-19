using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using NSec.Cryptography;

namespace Wavvon.Sdk;

/// <summary>
/// What a program signs in with: a bare key (<see cref="FromSeed(ReadOnlySpan{byte})"/>) or a program
/// identity (<see cref="ProgramIdentity"/>). Private keys never leave the object; only signatures do.
/// </summary>
public abstract class Identity : IDisposable
{
    private protected Identity() { }

    /// <summary>The key that signs in, lowercase hex.</summary>
    public abstract string PublicKey { get; }

    /// <summary>Signs <paramref name="message"/> and returns the 64-byte signature.</summary>
    public abstract byte[] Sign(ReadOnlySpan<byte> message);

    /// <summary>
    /// A bare key from a 32-byte Ed25519 seed the operator keeps in a file or environment variable. It
    /// signs in as itself and has no identity behind it: no devices, no home hub, no voice keys. A
    /// program that joins voice holds a <see cref="ProgramIdentity"/> instead.
    /// </summary>
    /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
    public static Identity FromSeed(ReadOnlySpan<byte> seed) => new SeedIdentity(Ed25519Key(seed));

    /// <summary>A bare key from a 32-byte Ed25519 seed written as 64 hex characters.</summary>
    /// <exception cref="ArgumentException">The text is not 64 hex characters.</exception>
    public static Identity FromSeed(string seedHex)
    {
        ArgumentNullException.ThrowIfNull(seedHex);
        var seed = Hex.TryDecode(seedHex.Trim()) ?? throw new ArgumentException("the seed is not hex", nameof(seedHex));
        return FromSeed(seed);
    }

    /// <summary>Checks an Ed25519 signature against a hex public key. Malformed input verifies as false.</summary>
    public static bool Verify(string publicKeyHex, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        var raw = publicKeyHex is null ? null : Hex.TryDecode(publicKeyHex);
        return raw is not null
            && NSec.Cryptography.PublicKey.TryImport(SignatureAlgorithm.Ed25519, raw, KeyBlobFormat.RawPublicKey, out var key)
            && key is not null
            && SignatureAlgorithm.Ed25519.Verify(key, message, signature);
    }

    internal static Key Ed25519Key(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != 32)
        {
            throw new ArgumentException("an Ed25519 seed is 32 bytes", nameof(seed));
        }
        return Key.Import(SignatureAlgorithm.Ed25519, seed, KeyBlobFormat.RawPrivateKey, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
    }

    internal static string PublicHex(Key key) => Hex.Encode(key.PublicKey.Export(KeyBlobFormat.RawPublicKey));

    /// <inheritdoc/>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>Releases the keys.</summary>
    /// <param name="disposing">Called from <see cref="Dispose()"/>.</param>
    protected virtual void Dispose(bool disposing)
    {
    }
}

/// <summary>A bare Ed25519 key that signs in as itself.</summary>
internal sealed class SeedIdentity(Key key) : Identity
{
    public override string PublicKey { get; } = PublicHex(key);

    public override byte[] Sign(ReadOnlySpan<byte> message) => SignatureAlgorithm.Ed25519.Sign(key, message);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            key.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// A program identity (identity-control.md, identity-control-rollout.md §2): a stable identity id
/// under a control chain, a controller key that signs what the identity says, and this device's
/// subkey, certified by the controller. A program is a one-device identity: it is its own master,
/// links no other device and has no recovery. It signs in with the subkey; the cert and the chain
/// ride along at every login, so the hub seats the identity id.
/// </summary>
/// <remarks>
/// Build one with <see cref="Create"/> or <see cref="Load"/> and persist <see cref="KeyFileJson"/>:
/// the same <c>wavvon.identity-keys</c> v1 file the JavaScript, Go and Python SDKs read and write.
/// Losing it loses the identity for good.
/// </remarks>
public sealed class ProgramIdentity : Identity
{
    /// <summary>The key file format.</summary>
    public const string KeyFileFormat = "wavvon.identity-keys";

    private readonly Key _subkey;
    private readonly object _gate = new();
    private readonly string? _candidateSeedHex;
    private readonly string? _blobKeyHex;
    private Key? _controller;
    private ControlChain _chain;

    private ProgramIdentity(Key subkey, string identityId, string deviceLabel, SubkeyCert cert, ControlChain chain, Key? controller,
        bool program, string? candidateSeedHex = null, string? blobKeyHex = null)
    {
        _subkey = subkey;
        PublicKey = PublicHex(subkey);
        IdentityId = identityId;
        DeviceLabel = deviceLabel;
        Cert = cert;
        _chain = chain;
        _controller = controller;
        IsProgram = program;
        // Kept for a key file a client made: a program never uses them, but must not drop them.
        _candidateSeedHex = candidateSeedHex;
        _blobKeyHex = blobKeyHex;
    }

    /// <summary>The key that signs in: this device's subkey, lowercase hex.</summary>
    public override string PublicKey { get; }

    /// <summary>The stable identity id: what peers pin and hubs seat.</summary>
    public string IdentityId { get; }

    /// <summary>This device's name.</summary>
    public string DeviceLabel { get; }

    /// <summary>This device's cert, presented at every login.</summary>
    public SubkeyCert Cert { get; }

    /// <summary>Whether the key file was made for a program (one device, never linked, never recovered).</summary>
    public bool IsProgram { get; }

    /// <summary>The control chain as this device last saw it: its own pin.</summary>
    public ControlChain Chain
    {
        get
        {
            lock (_gate)
            {
                return _chain;
            }
        }
    }

    /// <summary>Whether this device holds the head's controller key.</summary>
    public bool IsMaster
    {
        get
        {
            lock (_gate)
            {
                return _controller is not null;
            }
        }
    }

    /// <inheritdoc/>
    public override byte[] Sign(ReadOnlySpan<byte> message) => SignatureAlgorithm.Ed25519.Sign(_subkey, message);

    /// <summary>
    /// Makes a new program identity: a genesis key that signs record 0 and is then dropped, a
    /// controller key and this device's subkey, both random, and the subkey's cert in era 0. No home
    /// hub: the program names it with <see cref="Devices.PublishHomeHubsAsync"/>.
    /// </summary>
    /// <param name="deviceLabel">This device's name, shown with its records.</param>
    /// <param name="issuedAt">Unix seconds; <see langword="null"/> for now.</param>
    public static ProgramIdentity Create(string deviceLabel = "", ulong? issuedAt = null)
    {
        ArgumentNullException.ThrowIfNull(deviceLabel);
        var at = issuedAt ?? (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var controller = Ed25519Key(RandomNumberGenerator.GetBytes(32));
        var subkey = Ed25519Key(RandomNumberGenerator.GetBytes(32));
        ControlRecord record;
        using (var genesis = new SeedIdentity(Ed25519Key(RandomNumberGenerator.GetBytes(32))))
        {
            record = ControlChain.Genesis(genesis, PublicHex(controller), PublicHex(subkey), at);
        }
        var chain = ControlChain.Verify(record.IdentityId, [record]);
        var cert = Wire.BuildCert(m => SignatureAlgorithm.Ed25519.Sign(controller, m), chain.IdentityId, 0, PublicHex(subkey), deviceLabel, at);
        return new ProgramIdentity(subkey, chain.IdentityId, deviceLabel, cert, chain, controller, program: true);
    }

    /// <summary>
    /// Reads a key file (<see cref="KeyFileJson"/>'s output, or one another SDK wrote). The chain is
    /// verified, the cert must name the subkey and be live at the head, and a controller key that is
    /// not the head's is dropped.
    /// </summary>
    /// <exception cref="FormatException">The text is not a Wavvon identity key file.</exception>
    /// <exception cref="ControlChainException">The chain or the cert does not verify.</exception>
    public static ProgramIdentity Load(string keyFileJson)
    {
        ArgumentNullException.ThrowIfNull(keyFileJson);
        KeyFile f;
        try
        {
            f = JsonSerializer.Deserialize<KeyFile>(keyFileJson, WavvonJson.Options) ?? throw new JsonException("null");
        }
        catch (JsonException e)
        {
            throw new FormatException($"not a key file: {e.Message}", e);
        }
        if (f.Format != KeyFileFormat || f.V != 1)
        {
            throw new FormatException("not a Wavvon identity key file");
        }
        var identityId = f.IdentityId ?? "";
        var chain = ControlChain.Verify(identityId, f.Control ?? []);
        var subkey = KeyOf(f.SubkeySeedHex, "subkey seed");
        if (f.Cert is not { } cert || cert.SubkeyPubkey != PublicHex(subkey) || !chain.CertIsLive(cert))
        {
            subkey.Dispose();
            throw new ControlChainException("the cert does not link this device's subkey under the chain's head");
        }
        Key? controller = null;
        if (!string.IsNullOrEmpty(f.ControllerSeedHex))
        {
            controller = KeyOf(f.ControllerSeedHex, "controller seed");
            if (PublicHex(controller) != chain.HeadController)
            {
                controller.Dispose();
                controller = null;
            }
        }
        return new ProgramIdentity(subkey, identityId, f.DeviceLabel ?? "", cert, chain, controller, f.Program == true,
            string.IsNullOrEmpty(f.CandidateSeedHex) ? null : f.CandidateSeedHex,
            string.IsNullOrEmpty(f.BlobKeyHex) ? null : f.BlobKeyHex);
    }

    /// <summary>
    /// The key file to persist, as indented JSON. It holds private keys: keep it as private as any
    /// private key and never send it anywhere.
    /// </summary>
    public string KeyFileJson()
    {
        KeyFile f;
        lock (_gate)
        {
            f = new KeyFile
            {
                Format = KeyFileFormat,
                V = 1,
                IdentityId = IdentityId,
                DeviceLabel = DeviceLabel,
                SubkeySeedHex = Hex.Encode(_subkey.Export(KeyBlobFormat.RawPrivateKey)),
                Cert = Cert,
                Control = [.. _chain.Records],
                ControllerSeedHex = _controller is null ? null : Hex.Encode(_controller.Export(KeyBlobFormat.RawPrivateKey)),
                CandidateSeedHex = _candidateSeedHex,
                BlobKeyHex = _blobKeyHex,
                Program = IsProgram ? true : null,
            };
        }
        // The cert's not_after is written as null, as the other SDKs write it.
        var node = JsonSerializer.SerializeToNode(f, WavvonJson.Options)!.AsObject();
        node["cert"]!.AsObject()["not_after"] = Cert.NotAfter is { } n ? JsonValue.Create(n) : null;
        return node.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>
    /// Takes a newer chain of this identity (read from a home hub, or announced by
    /// <see cref="IdentityControlChangedEvent"/>). It is verified here; one below what this device
    /// holds throws <see cref="ControlRollbackException"/>, two transfers
    /// <see cref="IdentityConflictException"/>, and a losing fork changes nothing. A controller key
    /// that is no longer the head's is dropped. Persist <see cref="KeyFileJson"/> afterwards.
    /// </summary>
    /// <returns>Whether the chain changed.</returns>
    /// <exception cref="ControlChainException">The chain does not verify.</exception>
    public bool AdoptChain(IEnumerable<ControlRecord> records, string hubUrl = "")
    {
        var fetched = ControlChain.Verify(IdentityId, records);
        lock (_gate)
        {
            var cmp = ControlChain.Compare(_chain, fetched, hubUrl);
            if (cmp.Verdict is ChainVerdict.Same or ChainVerdict.Loses)
            {
                return false;
            }
            _chain = fetched;
            if (_controller is not null && PublicHex(_controller) != fetched.HeadController)
            {
                _controller.Dispose();
                _controller = null;
            }
            return true;
        }
    }

    /// <summary>What <c>/auth/verify</c> needs beside the signature.</summary>
    internal (SubkeyCert Cert, IReadOnlyList<ControlRecord> Chain) LoginProof()
    {
        lock (_gate)
        {
            return (Cert, _chain.Records);
        }
    }

    /// <summary>Signs as the head's controller, with the chain it signs at.</summary>
    /// <exception cref="NotMasterException">This device is not the master.</exception>
    internal (Func<byte[], byte[]> Sign, ControlChain Chain) Master(string what)
    {
        lock (_gate)
        {
            var controller = _controller ?? throw new NotMasterException(what);
            return (m => SignatureAlgorithm.Ed25519.Sign(controller, m), _chain);
        }
    }

    private static Key KeyOf(string? seedHex, string what)
    {
        var seed = seedHex is null ? null : Hex.TryDecode(seedHex);
        if (seed is not { Length: 32 })
        {
            throw new FormatException($"the key file's {what} is not 32 bytes of hex");
        }
        return Ed25519Key(seed);
    }

    /// <inheritdoc/>
    public override string ToString() => $"ProgramIdentity({IdentityId})";

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _subkey.Dispose();
            lock (_gate)
            {
                _controller?.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    private sealed record KeyFile
    {
        public string? Format { get; init; }
        public int? V { get; init; }
        public string? IdentityId { get; init; }
        public string? DeviceLabel { get; init; }
        public string? SubkeySeedHex { get; init; }
        public SubkeyCert? Cert { get; init; }
        public IReadOnlyList<ControlRecord>? Control { get; init; }
        public string? ControllerSeedHex { get; init; }
        public string? CandidateSeedHex { get; init; }
        public string? BlobKeyHex { get; init; }
        public bool? Program { get; init; }
    }
}
