using System.Net;
using System.Text.Json;
using Xunit;

namespace Wavvon.Sdk.Tests;

public sealed class DevicesTests
{
    private static readonly Uri HubUrl = new("http://hub/");

    /// <summary>
    /// An in-process hub for the device layer: capabilities, a login that accepts anything, and the
    /// identity routes, recording what was written.
    /// </summary>
    private sealed class IdentityHub
    {
        public List<(string Method, string Path, string Body)> Calls { get; } = [];
        public string? Designation { get; set; }
        public string? Control { get; set; }

        public FakeHandler Handler => new((request, body) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            Calls.Add((request.Method.Method, path, body ?? ""));
            if (path == "/info")
            {
                return Http.Json(new
                {
                    public_key = string.Concat(Enumerable.Repeat("cd", 32)),
                    capabilities = new[] { "channels.voice", "voice.webrtc", "voice.devicekeys", "identity.control", "dms.devices" },
                });
            }
            if (path == "/auth/challenge")
            {
                return Http.Json(new { challenge = string.Concat(Enumerable.Repeat("07", 32)), scheme = "tagged-v1" });
            }
            if (path == "/auth/verify")
            {
                return Http.Json(new { token = "tok", scope = "member" });
            }
            if (path.EndsWith("/designation", StringComparison.Ordinal))
            {
                if (request.Method == HttpMethod.Post)
                {
                    Designation = body;
                    return Http.Json(new { ok = true });
                }
                return Designation is null ? Http.Text(HttpStatusCode.NotFound) : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Designation) };
            }
            if (path.EndsWith("/control", StringComparison.Ordinal))
            {
                if (request.Method == HttpMethod.Post)
                {
                    return Http.Json(new { ok = true });
                }
                return Control is null ? Http.Text(HttpStatusCode.NotFound) : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Control) };
            }
            return Http.Json(new { ok = true });
        });
    }

    private static WavvonClient Client(IdentityHub hub, Identity identity) =>
        new(new WavvonClientOptions { HubUrl = HubUrl, Identity = identity, Handler = hub.Handler, Retry = Fast.Retry });

    [Fact]
    public async Task VoiceRefusesABareKeyWithAClearException()
    {
        var hub = new IdentityHub();
        using var identity = Identity.FromSeed(string.Concat(Enumerable.Repeat("5a", 32)));
        using var client = Client(hub, identity);
        await Assert.ThrowsAsync<NoIdentityControlException>(() => client.JoinVoiceAsync("c", TestContext.Current.CancellationToken));
        Assert.DoesNotContain(hub.Calls, c => c.Path.StartsWith("/identity/", StringComparison.Ordinal));
        Assert.Equal("", client.Devices.OwnIdentity);
        await Assert.ThrowsAsync<NoIdentityControlException>(() => client.Devices.OwnRecordAsync());
    }

    [Fact]
    public async Task NothingIsPublishedBeforeTheProgramNamesAHomeHub()
    {
        var hub = new IdentityHub();
        using var identity = ProgramIdentity.Create("bot");
        using var client = Client(hub, identity);
        await Assert.ThrowsAsync<NoHomeHubException>(() => client.Devices.EnsurePublishedAsync(TestContext.Current.CancellationToken));
        // Voice needs no home hub: its record is signed and checked against the own chain, never published.
        var record = await client.Devices.VoiceRecordAsync(TestContext.Current.CancellationToken);
        Assert.Equal(identity.IdentityId, record.IdentityId);
        Assert.True(Wire.VerifyDeviceKeyRecord(record, identity.Chain));
        Assert.DoesNotContain(hub.Calls, c => c.Method != "GET" && c.Path.StartsWith("/identity/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task HomeHubsThenTheDeviceKeyArePublishedOnlyWhenAsked()
    {
        var hub = new IdentityHub();
        using var identity = ProgramIdentity.Create("bot");
        using var client = Client(hub, identity);
        var ct = TestContext.Current.CancellationToken;

        var published = await client.Devices.PublishHomeHubsAsync(["http://hub/"], ct);
        Assert.Equal(["http://hub"], published.Accepted);
        Assert.True(Wire.VerifyHomeHubList(published.List, identity.Chain));
        Assert.Equal(1UL, published.List.Sequence);
        var writes = hub.Calls.Where(c => c.Method == "POST" && c.Path.StartsWith("/identity/", StringComparison.Ordinal)).Select(c => c.Path).ToList();
        Assert.Equal([$"/identity/{identity.IdentityId}/control", $"/identity/{identity.IdentityId}/designation"], writes);
        Assert.DoesNotContain(hub.Calls, c => c.Path.EndsWith("/device-keys", StringComparison.Ordinal));

        Assert.Equal(["http://hub"], await client.Devices.HomeHubsAsync(ct));
        var record = await client.Devices.PublishDeviceKeyAsync(ct);
        var put = Assert.Single(hub.Calls, c => c.Method == "PUT");
        Assert.Equal($"/identity/{identity.IdentityId}/device-keys", put.Path);
        var sent = JsonDocument.Parse(put.Body).RootElement.GetProperty("record").Deserialize<DeviceKeyRecord>(WavvonJson.Options)!;
        Assert.True(Wire.VerifyDeviceKeyRecord(sent, identity.Chain));
        Assert.Equal(record.DeviceId, sent.DeviceId);
        Assert.Equal((await client.Devices.OwnKeyAsync()).DhPubkeyHex, sent.DhPubkeyHex);
        Assert.Contains(hub.Calls, c => c.Path == $"/identity/{identity.IdentityId}/device-keys/{record.DeviceId}/seen");
        // Once published, voice does not publish again.
        Assert.Same(record, await client.Devices.EnsurePublishedAsync(ct));
        Assert.Single(hub.Calls, c => c.Method == "PUT");
    }

    private static DeviceKeyRecord PeerRecord(ProgramIdentity peer, string deviceId, string dh) =>
        Wire.BuildDeviceKeyRecord(peer, peer.Cert, deviceId, dh, "peer", 1700000000);

    private static string Dh(byte b) => string.Concat(Enumerable.Repeat(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture), 32));

    [Fact]
    public async Task APresentedDeviceIsCheckedAgainstItsChainAndPinned()
    {
        var hub = new IdentityHub();
        using var identity = ProgramIdentity.Create("bot");
        using var client = Client(hub, identity);
        using var peer = ProgramIdentity.Create("peer");
        using var stranger = ProgramIdentity.Create("stranger");
        List<DeviceEvent> events = [];
        client.Devices.Changed += (_, e) => events.Add(e);
        var device = string.Concat(Enumerable.Repeat("0a", 16));

        Assert.True(await client.Devices.CheckPresentedAsync(PeerRecord(peer, device, Dh(1)), peer.Chain.Records));
        // Pinned: the chain may now be left out.
        Assert.True(await client.Devices.CheckPresentedAsync(PeerRecord(peer, device, Dh(1))));
        // Another key for the same device is refused until accepted.
        Assert.False(await client.Devices.CheckPresentedAsync(PeerRecord(peer, device, Dh(2)), peer.Chain.Records));
        var changed = Assert.IsType<DeviceKeyChangedEvent>(Assert.Single(events));
        Assert.Equal((Dh(1), Dh(2)), (changed.Pinned, changed.Presented));
        await client.Devices.AcceptDeviceKeyAsync(peer.IdentityId, device);
        Assert.True(await client.Devices.CheckPresentedAsync(PeerRecord(peer, device, Dh(2))));

        // A record its chain does not certify, and a chain that is not the identity's.
        var forged = PeerRecord(stranger, device, Dh(3)) with { IdentityId = peer.IdentityId };
        await Assert.ThrowsAsync<InvalidDeviceRecordException>(() => client.Devices.CheckPresentedAsync(forged, peer.Chain.Records));
        await Assert.ThrowsAsync<ControlChainException>(() => client.Devices.CheckPresentedAsync(PeerRecord(peer, device, Dh(2)), stranger.Chain.Records));
        // Nothing presented and nothing pinned.
        await Assert.ThrowsAsync<RecipientHasNoDevicesException>(() => client.Devices.CheckPresentedAsync(PeerRecord(stranger, device, Dh(4))));
    }

    [Fact]
    public async Task AChainBelowThePinIsIgnoredAndAnAdvanceIsAnnounced()
    {
        var chains = ControlConformanceTests.Chains();
        var hub = new IdentityHub();
        using var identity = ProgramIdentity.Create("bot");
        using var client = Client(hub, identity);
        List<DeviceEvent> events = [];
        client.Devices.Changed += (_, e) => events.Add(e);
        var id = chains[0].IdentityId;

        await client.Devices.CheckChainAsync(id, chains[0].Records);
        var adopted = await client.Devices.CheckChainAsync(id, chains[2].Records);
        Assert.Equal(2UL, adopted.Sequence);
        Assert.Equal([ControlKind.Transfer, ControlKind.Recovery], events.OfType<IdentityChangedEvent>().Select(e => e.Kind));
        Assert.NotEmpty(events.OfType<IdentityChangedEvent>().Last().VouchedBy);

        events.Clear();
        var kept = await client.Devices.CheckChainAsync(id, chains[1].Records, "https://behind.example");
        Assert.Equal(adopted.HeadHash, kept.HeadHash);
        var behind = Assert.IsType<ControlBehindEvent>(Assert.Single(events));
        Assert.Equal((2UL, 1UL, "https://behind.example"), (behind.PinnedSequence, behind.ServedSequence, behind.HubUrl));

        // identity_control_changed reads the chain again from the hub; a rollback there changes nothing.
        hub.Control = JsonSerializer.Serialize(chains[1].Records, WavvonJson.Options);
        await client.Devices.HandleEventAsync(new IdentityControlChangedEvent(id, 1), TestContext.Current.CancellationToken);
        Assert.Equal(adopted.HeadHash, (await client.Devices.CheckChainAsync(id, null)).HeadHash);
    }
}
