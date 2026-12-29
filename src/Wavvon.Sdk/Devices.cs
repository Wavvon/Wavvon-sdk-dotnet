using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography;

namespace Wavvon.Sdk;

/// <summary>
/// Where the device layer keeps its state: this install's device key (a secret), the control
/// chains pinned for peers and the device keys pinned for their devices. The default keeps them in
/// memory for the life of the client; a program that wants them across restarts passes its own,
/// and keeps it as private as any private key.
/// </summary>
public interface IStateStore
{
    /// <summary>The value stored under <paramref name="key"/>, or <see langword="null"/>.</summary>
    ValueTask<string?> GetAsync(string key);

    /// <summary>Stores <paramref name="value"/> under <paramref name="key"/>, replacing any.</summary>
    ValueTask SetAsync(string key, string value);

    /// <summary>Removes <paramref name="key"/>; nothing happens when it is absent.</summary>
    ValueTask DeleteAsync(string key);
}

internal sealed class MemoryStateStore : IStateStore
{
    private readonly ConcurrentDictionary<string, string> _values = new();

    public ValueTask<string?> GetAsync(string key) => ValueTask.FromResult(_values.TryGetValue(key, out var v) ? v : null);

    public ValueTask SetAsync(string key, string value)
    {
        _values[key] = value;
        return ValueTask.CompletedTask;
    }

    public ValueTask DeleteAsync(string key)
    {
        _values.TryRemove(key, out _);
        return ValueTask.CompletedTask;
    }
}

/// <summary>This install's device: its id and X25519 public key.</summary>
/// <param name="DeviceId">16 random bytes, hex.</param>
/// <param name="DhPubkeyHex">The X25519 public key voice keys are wrapped to, hex.</param>
/// <param name="Label">The device's name.</param>
public sealed record OwnDeviceKey(string DeviceId, string DhPubkeyHex, string Label);

/// <summary>What <see cref="Devices.PublishHomeHubsAsync"/> did.</summary>
/// <param name="List">The signed list.</param>
/// <param name="Accepted">The hubs that took it.</param>
/// <param name="Failed">The hubs that refused it or could not be reached, with why.</param>
public sealed record HomeHubsPublished(HomeHubList List, IReadOnlyList<string> Accepted, IReadOnlyDictionary<string, Exception> Failed);

/// <summary>Something the device layer noticed about an identity. Switch on the concrete type.</summary>
public abstract record DeviceEvent
{
    private protected DeviceEvent() { }
}

/// <summary>An identity's master changed: a transfer or a recovery was adopted past the pin.</summary>
/// <param name="IdentityId">The identity.</param>
/// <param name="Own">Whether it is this program's own.</param>
/// <param name="Kind"><see cref="ControlKind.Transfer"/> or <see cref="ControlKind.Recovery"/>.</param>
/// <param name="Sequence">The record's sequence.</param>
/// <param name="VouchedBy">For a recovery, the hub that vouched for it; empty otherwise.</param>
public sealed record IdentityChangedEvent(string IdentityId, bool Own, string Kind, ulong Sequence, string VouchedBy) : DeviceEvent;

/// <summary>A hub served a chain below the pin, or a fork that loses: it is ignored and the pin stays.</summary>
/// <param name="IdentityId">The identity.</param>
/// <param name="HubUrl">The hub that served it.</param>
/// <param name="PinnedSequence">The sequence pinned.</param>
/// <param name="ServedSequence">The sequence served.</param>
public sealed record ControlBehindEvent(string IdentityId, string HubUrl, ulong PinnedSequence, ulong ServedSequence) : DeviceEvent;

/// <summary>Two transfers extend the same head of an identity; it is refused until <see cref="Devices.AcceptIdentityHeadAsync"/>.</summary>
/// <param name="IdentityId">The identity.</param>
/// <param name="PinnedHead">The record hash pinned.</param>
/// <param name="FetchedHead">The competing record hash.</param>
public sealed record IdentityConflictEvent(string IdentityId, string PinnedHead, string FetchedHead) : DeviceEvent;

/// <summary>A known device presented another key than the one pinned; it is refused until <see cref="Devices.AcceptDeviceKeyAsync"/>.</summary>
/// <param name="IdentityId">The identity.</param>
/// <param name="DeviceId">The device.</param>
/// <param name="Label">Its name.</param>
/// <param name="Pinned">The key pinned, hex.</param>
/// <param name="Presented">The key presented now, hex.</param>
public sealed record DeviceKeyChangedEvent(string IdentityId, string DeviceId, string Label, string Pinned, string Presented) : DeviceEvent;

/// <summary>
/// A program's device layer (multi-device-dms.md, identity-control.md §6 and §8), community-axis
/// only: this install's random X25519 device key and its signed record, the explicit home hub
/// list, and the checks of the peers' records against their control chains, each chain pinned (id,
/// sequence, head) and never allowed to go back. Get it from <see cref="WavvonClient.Devices"/>.
/// </summary>
/// <remarks>
/// Nothing here runs on its own. The program names its home hubs with
/// <see cref="PublishHomeHubsAsync"/> and publishes its device key with
/// <see cref="PublishDeviceKeyAsync"/>, which throws <see cref="NoHomeHubException"/> until a home
/// hub is named. Voice needs no home hub (<see cref="VoiceRecordAsync"/>).
/// </remarks>
public sealed class Devices : IDisposable
{
    private readonly WavvonClient _client;
    private readonly IStateStore _store;
    private readonly string _label;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly SemaphoreSlim _publishLock = new(1, 1);
    private DeviceKeyRecord? _published;

    internal Devices(WavvonClient client, IStateStore store, string label)
    {
        _client = client;
        _store = store;
        _label = label;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _lock.Dispose();
        _publishLock.Dispose();
    }

    /// <summary>Raised for each <see cref="DeviceEvent"/>. Handlers run synchronously and must not block.</summary>
    public event EventHandler<DeviceEvent>? Changed;

    /// <summary>The identity id this program belongs to; empty for a bare key.</summary>
    public string OwnIdentity => _client.Identity is ProgramIdentity p ? p.IdentityId : "";

    private ProgramIdentity Ident => _client.Identity as ProgramIdentity ?? throw new NoIdentityControlException();

    private string OwnHub => _client.HubUrl.AbsoluteUri.TrimEnd('/');

    private void Emit(DeviceEvent e) => Changed?.Invoke(this, e);

    private static ulong Now => (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    private static string P(string identityId, string rest = "") => $"identity/{Uri.EscapeDataString(identityId)}{rest}";

    private async Task<T?> GetJsonAsync<T>(string key)
    {
        var raw = await _store.GetAsync(key).ConfigureAwait(false);
        if (raw is null)
        {
            return default;
        }
        try
        {
            return JsonSerializer.Deserialize<T>(raw, WavvonJson.Options);
        }
        catch (JsonException e)
        {
            throw new WavvonException($"state {key} is not valid: {e.Message}", e);
        }
    }

    private ValueTask SetJsonAsync<T>(string key, T value) => _store.SetAsync(key, JsonSerializer.Serialize(value, WavvonJson.Options));

    // ---- home hubs ----

    /// <summary>
    /// The home hub list <paramref name="hub"/> holds for the identity, checked against
    /// <paramref name="chain"/>; <see langword="null"/> when it holds none. A list that is not live under
    /// the chain is an error: the hub is not trusted with it.
    /// </summary>
    private async Task<HomeHubList?> DesignationAsync(string hub, ControlChain chain, bool quick, CancellationToken ct)
    {
        string? body;
        try
        {
            body = await _client.HubCallAsync(hub, HttpMethod.Get, P(chain.IdentityId, "/designation"), null, quick, ct).ConfigureAwait(false);
        }
        catch (HubException e) when (e.Status == HttpStatusCode.NotFound)
        {
            return null;
        }
        HomeHubList? list = null;
        try
        {
            list = body is null ? null : JsonSerializer.Deserialize<HomeHubList>(body, WavvonJson.Options);
        }
        catch (JsonException)
        {
        }
        if (list is null || !Wire.VerifyHomeHubList(list, chain))
        {
            throw new HubException(HttpStatusCode.OK, "the home hub list is not live under the identity's control chain");
        }
        return list;
    }

    /// <summary>
    /// The home hubs the program named, read from its hub and checked against its chain. Nothing is
    /// chosen here: with none named this throws <see cref="NoHomeHubException"/>.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    public async Task<IReadOnlyList<string>> HomeHubsAsync(CancellationToken cancellationToken = default)
    {
        var chain = Ident.Chain;
        HomeHubList? list;
        try
        {
            list = await DesignationAsync(OwnHub, chain, false, cancellationToken).ConfigureAwait(false);
        }
        catch (WavvonException)
        {
            if (await GetJsonAsync<List<string>>("home/own").ConfigureAwait(false) is { Count: > 0 } cached)
            {
                return cached;
            }
            throw;
        }
        if (list is null || list.Hubs.Count == 0)
        {
            throw new NoHomeHubException();
        }
        List<string> hubs = [.. list.Hubs.Select(h => h.TrimEnd('/'))];
        await SetJsonAsync("home/own", hubs).ConfigureAwait(false);
        return hubs;
    }

    /// <summary>
    /// Names the identity's home hubs, in order of preference: the master signs the list and writes
    /// it to every hub in it, after the control chain each hub needs to check it. Each hub must have
    /// met the identity (the program signed in there once). This is the program's own decision: the
    /// SDK never names a home hub by itself.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    /// <exception cref="NotMasterException">This device is not the master.</exception>
    /// <exception cref="WavvonException">No hub took the list.</exception>
    public async Task<HomeHubsPublished> PublishHomeHubsAsync(IEnumerable<string> hubs, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(hubs);
        List<string> urls = [];
        foreach (var h in hubs)
        {
            var t = h.TrimEnd('/');
            if (t.Length > 0 && !urls.Contains(t))
            {
                urls.Add(t);
            }
        }
        if (urls.Count == 0)
        {
            throw new ArgumentException("name at least one home hub", nameof(hubs));
        }
        var (sign, chain) = Ident.Master("choose the home hubs");
        // A hub takes a chain only for an identity it has met: sign in here first.
        await _client.LoginAsync(cancellationToken).ConfigureAwait(false);
        ulong current = 0;
        foreach (var hub in urls.Prepend(OwnHub))
        {
            try
            {
                if (await DesignationAsync(hub, chain, true, cancellationToken).ConfigureAwait(false) is { } l)
                {
                    current = Math.Max(current, l.Sequence);
                }
            }
            catch (WavvonException)
            {
            }
        }
        var list = Wire.BuildHomeHubList(sign, chain.IdentityId, chain.Sequence, urls, Now, current + 1);
        List<string> accepted = [];
        Dictionary<string, Exception> failed = [];
        foreach (var hub in urls)
        {
            try
            {
                await _client.HubCallAsync(hub, HttpMethod.Post, P(chain.IdentityId, "/control"), chain.Records, false, cancellationToken).ConfigureAwait(false);
                await _client.HubCallAsync(hub, HttpMethod.Post, P(chain.IdentityId, "/designation"), list, false, cancellationToken).ConfigureAwait(false);
                accepted.Add(hub);
            }
            catch (WavvonException e)
            {
                failed[hub] = e;
            }
        }
        if (accepted.Count == 0)
        {
            throw new WavvonException($"no hub took the home hub list: {failed[urls[0]].Message}", failed[urls[0]]);
        }
        await SetJsonAsync("home/own", urls).ConfigureAwait(false);
        _published = null;
        return new HomeHubsPublished(list, accepted, failed);
    }

    // ---- this device ----

    private sealed record StoredKey(string DeviceId, string SecretHex, string Label, ulong IssuedAt, ulong RecoverySeq);

    private async Task<StoredKey> StoredKeyAsync()
    {
        var era = Ident.Chain.LastRecovery;
        await _lock.WaitAsync().ConfigureAwait(false);
        try
        {
            // A recovery gives every device a new id.
            if (await GetJsonAsync<StoredKey>("device/self").ConfigureAwait(false) is { } k && k.RecoverySeq == era)
            {
                return k;
            }
            var made = new StoredKey(
                Hex.Encode(RandomNumberGenerator.GetBytes(16)),
                Hex.Encode(RandomNumberGenerator.GetBytes(32)),
                _label.Length > 0 ? _label : Ident.DeviceLabel,
                Now,
                era);
            await SetJsonAsync("device/self", made).ConfigureAwait(false);
            return made;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static Key DhKey(StoredKey k)
    {
        var secret = Hex.TryDecode(k.SecretHex);
        if (secret is not { Length: 32 })
        {
            throw new WavvonException("the stored device key is not 32 bytes");
        }
        return Key.Import(KeyAgreementAlgorithm.X25519, secret, KeyBlobFormat.RawPrivateKey);
    }

    private static string DhPublic(StoredKey k)
    {
        using var key = DhKey(k);
        return Hex.Encode(key.PublicKey.Export(KeyBlobFormat.RawPublicKey));
    }

    /// <summary>This install's device id and X25519 public key, made on first use (and again after a recovery).</summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    public async Task<OwnDeviceKey> OwnKeyAsync()
    {
        var k = await StoredKeyAsync().ConfigureAwait(false);
        return new OwnDeviceKey(k.DeviceId, DhPublic(k), k.Label);
    }

    /// <summary>This device's record, signed by its subkey.</summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    public async Task<DeviceKeyRecord> OwnRecordAsync()
    {
        var k = await StoredKeyAsync().ConfigureAwait(false);
        var ident = Ident;
        return Wire.BuildDeviceKeyRecord(ident, ident.Cert, k.DeviceId, DhPublic(k), k.Label, k.IssuedAt);
    }

    /// <summary>HKDF-SHA256 over X25519(this device's secret, <paramref name="peer"/>).</summary>
    internal async Task<byte[]> DeriveAsync(byte[] peer, byte[] salt, byte[] info)
    {
        var k = await StoredKeyAsync().ConfigureAwait(false);
        using var key = DhKey(k);
        return VoiceCrypto.Derive(key, peer, salt, info);
    }

    /// <summary>
    /// Makes sure the device key is published: its record on every home hub. Done once per client;
    /// <see cref="PublishDeviceKeyAsync"/> forces it again.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    /// <exception cref="NoHomeHubException">The identity has no home hub yet.</exception>
    /// <exception cref="DeviceDetachedException">The hubs say this device was detached or retired.</exception>
    /// <exception cref="UnsupportedByHubException">The hub lacks <c>identity.control</c> or <c>dms.devices</c>.</exception>
    public Task<DeviceKeyRecord> EnsurePublishedAsync(CancellationToken cancellationToken = default) => PublishAsync(false, cancellationToken);

    /// <summary>
    /// Publishes this device's key record on its own hub and every home hub and reports the device in
    /// use. The program calls it once its home hubs are named; nothing calls it on a schedule.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    /// <exception cref="NoHomeHubException">The identity has no home hub yet.</exception>
    /// <exception cref="DeviceDetachedException">The hubs say this device was detached or retired.</exception>
    /// <exception cref="UnsupportedByHubException">The hub lacks <c>identity.control</c> or <c>dms.devices</c>.</exception>
    public Task<DeviceKeyRecord> PublishDeviceKeyAsync(CancellationToken cancellationToken = default) => PublishAsync(true, cancellationToken);

    /// <summary>
    /// The record a voice join carries. Voice needs no home hub: the record travels inline in
    /// <c>voice_join</c>, and the hub and every peer check it against the chain sent with it. With a
    /// home hub it is also published, as for DMs; without one it is only checked against the own chain.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    /// <exception cref="DeviceDetachedException">This device's cert is no longer live, or the hubs say it was detached or retired.</exception>
    /// <exception cref="UnsupportedByHubException">The hub lacks <c>identity.control</c> or <c>dms.devices</c>.</exception>
    public async Task<DeviceKeyRecord> VoiceRecordAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await EnsurePublishedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NoHomeHubException)
        {
        }
        var ident = Ident;
        if (!ident.Chain.CertIsLive(ident.Cert))
        {
            throw new DeviceDetachedException((await OwnKeyAsync().ConfigureAwait(false)).DeviceId);
        }
        return await OwnRecordAsync().ConfigureAwait(false);
    }

    private async Task<DeviceKeyRecord> PublishAsync(bool refresh, CancellationToken ct)
    {
        await _publishLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!refresh && _published is { } done)
            {
                return done;
            }
            var ident = Ident;
            await _client.RequireCapabilityAsync("identity.control", ct).ConfigureAwait(false);
            await _client.RequireCapabilityAsync("dms.devices", ct).ConfigureAwait(false);
            if (!ident.Chain.CertIsLive(ident.Cert))
            {
                throw new DeviceDetachedException((await OwnKeyAsync().ConfigureAwait(false)).DeviceId);
            }
            var homes = await HomeHubsAsync(ct).ConfigureAwait(false);
            var record = await OwnRecordAsync().ConfigureAwait(false);
            var own = OwnHub;
            foreach (var hub in homes.Where(h => h != own).Prepend(own))
            {
                try
                {
                    await _client.HubCallAsync(hub, HttpMethod.Put, P(record.IdentityId, "/device-keys"), new { record }, false, ct).ConfigureAwait(false);
                }
                catch (HubException e) when (e.Status == HttpStatusCode.Conflict && (e.Body.Contains("device_detached", StringComparison.Ordinal) || e.Body.Contains("device_retired", StringComparison.Ordinal)))
                {
                    _published = null;
                    throw new DeviceDetachedException(record.DeviceId);
                }
                catch (WavvonException) when (hub != own)
                {
                    // Another home hub that refuses or is down is caught up on the next publish.
                }
            }
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, P(record.IdentityId, $"/device-keys/{Uri.EscapeDataString(record.DeviceId)}/seen"));
                using var _ = await _client.SendAsync(request, ct).ConfigureAwait(false);
            }
            catch (HubException e) when (e.Status == HttpStatusCode.Conflict && e.Body.Contains("device_detached", StringComparison.Ordinal))
            {
                throw new DeviceDetachedException(record.DeviceId);
            }
            _published = record;
            return record;
        }
        finally
        {
            _publishLock.Release();
        }
    }

    // ---- chains ----

    private async Task<ControlChain?> PinnedChainAsync(string identityId)
    {
        if (identityId.Length > 0 && identityId == OwnIdentity)
        {
            return Ident.Chain;
        }
        return await GetJsonAsync<List<ControlRecord>>("control/" + identityId).ConfigureAwait(false) is { } records
            ? ControlChain.Verify(identityId, records)
            : null;
    }

    private sealed record ConflictPin(string Pinned, string Fetched);

    private async Task ThrowIfConflictAsync(string identityId)
    {
        if (await GetJsonAsync<ConflictPin>("conflict/" + identityId).ConfigureAwait(false) is { } c)
        {
            throw new IdentityConflictException(identityId, c.Pinned, c.Fetched);
        }
    }

    /// <summary>
    /// Checks a chain served for <paramref name="identityId"/> against the pin and adopts it when it
    /// advances or wins a fork; a first chain is pinned as served. Returns the chain to trust. A chain
    /// below the pin, or a losing fork, is ignored (<see cref="ControlBehindEvent"/>); two transfers
    /// throw <see cref="IdentityConflictException"/> and block the identity until
    /// <see cref="AcceptIdentityHeadAsync"/>. With no records it is the pinned chain.
    /// </summary>
    /// <param name="identityId">The identity.</param>
    /// <param name="records">The chain as served, genesis first.</param>
    /// <param name="servedBy">The hub that served it; empty for this client's hub.</param>
    /// <exception cref="ControlChainException">The chain does not verify.</exception>
    /// <exception cref="RecipientHasNoDevicesException">No records, and none pinned.</exception>
    public async Task<ControlChain> CheckChainAsync(string identityId, IReadOnlyList<ControlRecord>? records, string servedBy = "")
    {
        ArgumentNullException.ThrowIfNull(identityId);
        servedBy = servedBy.Length > 0 ? servedBy : OwnHub;
        await _lock.WaitAsync().ConfigureAwait(false);
        List<DeviceEvent> events = [];
        try
        {
            var pinned = await PinnedChainAsync(identityId).ConfigureAwait(false);
            if (records is not { Count: > 0 })
            {
                return pinned ?? throw new RecipientHasNoDevicesException(identityId);
            }
            var fetched = ControlChain.Verify(identityId, records);
            if (pinned is null)
            {
                await SetJsonAsync("control/" + identityId, fetched.Records).ConfigureAwait(false);
                return fetched;
            }
            ChainComparison cmp;
            try
            {
                cmp = ControlChain.Compare(pinned, fetched, servedBy);
            }
            catch (ControlRollbackException)
            {
                events.Add(new ControlBehindEvent(identityId, servedBy, pinned.Sequence, fetched.Sequence));
                return pinned;
            }
            catch (IdentityConflictException e)
            {
                await SetJsonAsync("conflict/" + identityId, new ConflictPin(e.PinnedHead, e.FetchedHead)).ConfigureAwait(false);
                events.Add(new IdentityConflictEvent(identityId, e.PinnedHead, e.FetchedHead));
                throw;
            }
            if (cmp.Verdict == ChainVerdict.Same)
            {
                return pinned;
            }
            if (cmp.Verdict == ChainVerdict.Loses)
            {
                events.Add(new ControlBehindEvent(identityId, servedBy, pinned.Sequence, fetched.Sequence));
                return pinned;
            }
            var start = cmp.Verdict == ChainVerdict.Replaced ? cmp.At : pinned.Sequence + 1;
            var own = identityId == OwnIdentity;
            if (own)
            {
                Ident.AdoptChain(fetched.Records, servedBy);
                _published = null;
            }
            else
            {
                await SetJsonAsync("control/" + identityId, fetched.Records).ConfigureAwait(false);
            }
            foreach (var r in fetched.Records.Skip((int)start).Where(r => r.Kind is ControlKind.Transfer or ControlKind.Recovery))
            {
                events.Add(new IdentityChangedEvent(identityId, own, r.Kind, r.Sequence, VouchedBy(r)));
            }
            return fetched;
        }
        finally
        {
            _lock.Release();
            foreach (var e in events)
            {
                Emit(e);
            }
        }
    }

    private static string VouchedBy(ControlRecord r) =>
        r.Kind == ControlKind.Recovery
        && r.Evidence is { ValueKind: JsonValueKind.Object } e
        && e.TryGetProperty("vouch", out var v) && v.ValueKind == JsonValueKind.Object
        && v.TryGetProperty("hub_pubkey", out var h) && h.ValueKind == JsonValueKind.String
            ? h.GetString()!
            : "";

    /// <summary>
    /// Follows <see cref="IdentityControlChangedEvent"/>: the identity's chain is read again from this
    /// client's hub and checked against the pin. Other events are ignored; a hub that cannot answer
    /// leaves the pin as it was.
    /// </summary>
    public async Task HandleEventAsync(WsEvent ev, CancellationToken cancellationToken = default)
    {
        if (ev is not IdentityControlChangedEvent changed)
        {
            return;
        }
        try
        {
            await RefreshChainAsync(changed.IdentityId, cancellationToken).ConfigureAwait(false);
        }
        catch (WavvonException)
        {
        }
    }

    private async Task<ControlChain> RefreshChainAsync(string identityId, CancellationToken ct)
    {
        var body = await _client.HubCallAsync(OwnHub, HttpMethod.Get, P(identityId, "/control"), null, false, ct).ConfigureAwait(false);
        List<ControlRecord> records;
        try
        {
            records = (body is null ? null : JsonSerializer.Deserialize<List<ControlRecord>>(body, WavvonJson.Options)) ?? [];
        }
        catch (JsonException e)
        {
            throw new ControlChainException("the hub served a malformed control chain", e);
        }
        return await CheckChainAsync(identityId, records).ConfigureAwait(false);
    }

    /// <summary>
    /// After an identity conflict, the program checked with the peer out of band and accepts the chain
    /// the hub serves now: the pin is replaced and the identity unblocked.
    /// </summary>
    public async Task AcceptIdentityHeadAsync(string identityId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identityId);
        await _store.DeleteAsync("conflict/" + identityId).ConfigureAwait(false);
        await _store.DeleteAsync("control/" + identityId).ConfigureAwait(false);
        await RefreshChainAsync(identityId, cancellationToken).ConfigureAwait(false);
    }

    // ---- peers' devices ----

    private sealed record PinnedDevice(string Dh, string Label, string Signer, string? Blocked = null);

    /// <summary>
    /// Checks a record a peer presented inline (a voice roster) with the chain it presented beside it
    /// (<see langword="null"/>: the pinned chain). The chain is checked against the pin, the record
    /// against the chain, and the device against its pin: the first key seen for a device is pinned.
    /// </summary>
    /// <returns>Whether to use it: <see langword="false"/> when the device's key changed since it was pinned.</returns>
    /// <exception cref="InvalidDeviceRecordException">The record does not verify.</exception>
    /// <exception cref="IdentityConflictException">The identity is in conflict.</exception>
    /// <exception cref="ControlChainException">The chain does not verify.</exception>
    /// <exception cref="RecipientHasNoDevicesException">No chain presented and none pinned.</exception>
    public async Task<bool> CheckPresentedAsync(DeviceKeyRecord record, IReadOnlyList<ControlRecord>? chain = null)
    {
        ArgumentNullException.ThrowIfNull(record);
        var identityId = record.IdentityId ?? "";
        await ThrowIfConflictAsync(identityId).ConfigureAwait(false);
        var trusted = await CheckChainAsync(identityId, chain).ConfigureAwait(false);
        if (!Wire.VerifyDeviceKeyRecord(record, trusted, Now))
        {
            throw new InvalidDeviceRecordException(identityId);
        }
        DeviceKeyChangedEvent? changed = null;
        await _lock.WaitAsync().ConfigureAwait(false);
        try
        {
            var pins = await GetJsonAsync<Dictionary<string, PinnedDevice>>("devs/" + identityId).ConfigureAwait(false) ?? [];
            if (pins.TryGetValue(record.DeviceId, out var pin))
            {
                if (pin.Dh == record.DhPubkeyHex)
                {
                    return true;
                }
                if (pin.Blocked != record.DhPubkeyHex)
                {
                    pins[record.DeviceId] = pin with { Blocked = record.DhPubkeyHex };
                    await SetJsonAsync("devs/" + identityId, pins).ConfigureAwait(false);
                    changed = new DeviceKeyChangedEvent(identityId, record.DeviceId, pin.Label, pin.Dh, record.DhPubkeyHex);
                }
                return false;
            }
            pins[record.DeviceId] = new PinnedDevice(record.DhPubkeyHex, record.Label, record.SignerPubkey);
            await SetJsonAsync("devs/" + identityId, pins).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _lock.Release();
            if (changed is not null)
            {
                Emit(changed);
            }
        }
    }

    /// <summary>Records that the program checked and accepts the new key of a known device (after <see cref="DeviceKeyChangedEvent"/>).</summary>
    public async Task AcceptDeviceKeyAsync(string identityId, string deviceId)
    {
        ArgumentNullException.ThrowIfNull(identityId);
        ArgumentNullException.ThrowIfNull(deviceId);
        await _lock.WaitAsync().ConfigureAwait(false);
        try
        {
            var pins = await GetJsonAsync<Dictionary<string, PinnedDevice>>("devs/" + identityId).ConfigureAwait(false) ?? [];
            if (pins.TryGetValue(deviceId, out var pin) && pin.Blocked is { } blocked)
            {
                pins[deviceId] = new PinnedDevice(blocked, pin.Label, "");
                await SetJsonAsync("devs/" + identityId, pins).ConfigureAwait(false);
            }
        }
        finally
        {
            _lock.Release();
        }
    }
}
