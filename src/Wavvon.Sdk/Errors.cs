using System.Net;

namespace Wavvon.Sdk;

/// <summary>Base class: every exception this SDK throws on purpose derives from it.</summary>
public class WavvonException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public WavvonException(string message) : base(message) { }

    /// <summary>Creates the exception with a message and the exception that caused it.</summary>
    public WavvonException(string message, Exception? innerException) : base(message, innerException) { }
}

/// <summary>The hub does not advertise a capability the call needs. Never a version check.</summary>
public sealed class UnsupportedByHubException(string capability)
    : WavvonException($"this hub does not advertise the \"{capability}\" capability")
{
    /// <summary>The capability string the hub did not list in <c>GET /info</c>.</summary>
    public string Capability { get; } = capability;
}

/// <summary>
/// The hub could not be reached or kept saying "not now" (429, 5xx, timeout, network) until the
/// retry budget ran out. This is not an answer: the request may succeed later, and nothing about
/// the resource can be concluded from it.
/// </summary>
public sealed class HubUnavailableException(string message, HttpStatusCode? lastStatus, Exception? innerException)
    : WavvonException(message, innerException)
{
    /// <summary>The last transient status, or <see langword="null"/> after a network error or timeout.</summary>
    public HttpStatusCode? LastStatus { get; } = lastStatus;
}

/// <summary>A definitive refusal from the hub: any non-success status other than 429 and 5xx.</summary>
public sealed class HubException(HttpStatusCode status, string body)
    : WavvonException($"hub answered {(int)status}: {body}")
{
    /// <summary>The HTTP status the hub answered with.</summary>
    public HttpStatusCode Status { get; } = status;

    /// <summary>The response body, which carries the hub's own explanation.</summary>
    public string Body { get; } = body;
}

/// <summary>
/// A poll cursor is older than the hub's 72-hour window: events after it were missed and cannot be
/// replayed. Resynchronise from REST, then poll without a cursor.
/// </summary>
public sealed class ReplayUnavailableException(long earliestSeq, long earliestAt)
    : WavvonException($"events before seq {earliestSeq} are outside the hub's replay window")
{
    /// <summary>The oldest seq the hub still holds.</summary>
    public long EarliestSeq { get; } = earliestSeq;

    /// <summary>When that event happened, in Unix seconds.</summary>
    public long EarliestAt { get; } = earliestAt;
}

/// <summary>The challenge could not be answered safely (unknown scheme, wrong length).</summary>
public sealed class AuthSchemeException(string message) : WavvonException(message);

/// <summary>A webhook request failed verification; answer it with 401 and do nothing else.</summary>
public sealed class WebhookVerificationException(string message) : WavvonException(message);

/// <summary>A control chain that does not verify, or a record that does not extend it (identity-control.md §4-6).</summary>
public sealed class ControlChainException : WavvonException
{
    /// <summary>Creates the exception.</summary>
    public ControlChainException(string message) : base($"control chain: {message}") => Detail = message;

    /// <summary>Creates the exception with the exception that caused it.</summary>
    public ControlChainException(string message, Exception? innerException) : base($"control chain: {message}", innerException) => Detail = message;

    /// <summary>What does not verify.</summary>
    public string Detail { get; }
}

/// <summary>
/// A hub served a control chain whose head is below the one already seen: it is behind, or hiding
/// newer records. The chain is refused and the pin stays.
/// </summary>
public sealed class ControlRollbackException(string identityId, ulong pinnedSequence, ulong servedSequence, string hubUrl = "")
    : WavvonException($"{(hubUrl.Length > 0 ? hubUrl : "a hub")} served control sequence {servedSequence} for {identityId}, below the {pinnedSequence} already seen")
{
    /// <summary>The identity.</summary>
    public string IdentityId { get; } = identityId;

    /// <summary>The sequence already seen.</summary>
    public ulong PinnedSequence { get; } = pinnedSequence;

    /// <summary>The sequence the hub served.</summary>
    public ulong ServedSequence { get; } = servedSequence;

    /// <summary>The hub that served it; empty for this client's hub.</summary>
    public string HubUrl { get; } = hubUrl;
}

/// <summary>
/// Two transfers extend the same head of an identity, possible only with a stolen controller key.
/// Its devices are refused until the program calls <see cref="Devices.AcceptIdentityHeadAsync"/>.
/// </summary>
public sealed class IdentityConflictException(string identityId, string pinnedHead, string fetchedHead)
    : WavvonException($"two control records extend the same head of {identityId}: an identity conflict")
{
    /// <summary>The identity.</summary>
    public string IdentityId { get; } = identityId;

    /// <summary>The record hash pinned.</summary>
    public string PinnedHead { get; } = pinnedHead;

    /// <summary>The competing record hash.</summary>
    public string FetchedHead { get; } = fetchedHead;
}

/// <summary>
/// The call needs a program identity (<see cref="ProgramIdentity"/>) and the client signs in with a
/// bare key (<see cref="Identity.FromSeed(string)"/>). Voice is one such call.
/// </summary>
public sealed class NoIdentityControlException()
    : WavvonException("this needs a program identity (ProgramIdentity.Create or ProgramIdentity.Load), not a bare key");

/// <summary>Only the master device signs the home hub list, and this device is not the master.</summary>
public sealed class NotMasterException(string what) : WavvonException($"only the master device can {what}")
{
    /// <summary>What was asked.</summary>
    public string What { get; } = what;
}

/// <summary>
/// The identity has no home hub yet, so its device key cannot be published and voice waits. The
/// program names one with <see cref="Devices.PublishHomeHubsAsync"/>; nothing is chosen for it.
/// </summary>
public sealed class NoHomeHubException()
    : WavvonException("choose a home hub first (Devices.PublishHomeHubsAsync): this identity has none");

/// <summary>
/// The hubs say this device was detached or retired; its key record is refused. A program, which is
/// its own master, publishes a new device key with <see cref="Devices.PublishDeviceKeyAsync"/>.
/// </summary>
public sealed class DeviceDetachedException(string deviceId) : WavvonException($"device {deviceId} was detached")
{
    /// <summary>The device.</summary>
    public string DeviceId { get; } = deviceId;
}

/// <summary>A device record a peer presented (in a voice roster) does not verify: its chain, its signature or its cert's expiry.</summary>
public sealed class InvalidDeviceRecordException(string publicKey)
    : WavvonException($"the device record presented by {publicKey} does not verify")
{
    /// <summary>The peer.</summary>
    public string PublicKey { get; } = publicKey;
}

/// <summary>No control chain is known for the identity, so none of its devices can be trusted.</summary>
public sealed class RecipientHasNoDevicesException(string identityId)
    : WavvonException($"no control chain is known for {identityId}")
{
    /// <summary>The identity.</summary>
    public string IdentityId { get; } = identityId;
}

/// <summary>What went wrong in a voice room.</summary>
public enum VoiceErrorKind
{
    /// <summary>The socket or the WebRTC data channel failed, or the hub did not answer in time.</summary>
    Transport,

    /// <summary>The hub refused a voice request.</summary>
    Refused,

    /// <summary>The packet is not one 20 ms Opus packet.</summary>
    BadFrame,

    /// <summary>The room was left, or is being joined again.</summary>
    NotInRoom,

    /// <summary>The room gives this program no talk power; the relay would drop what it sends.</summary>
    MayNotSpeak,

    /// <summary>The sealed packet would not fit one SCTP chunk.</summary>
    PacketTooLarge,

    /// <summary>The room has no zone with that id.</summary>
    UnknownZone,

    /// <summary>The position has the wrong number of coordinates for its zone.</summary>
    BadPosition,

    /// <summary>A peer's device key cannot be used: it changed since it was pinned, or it names another device than the one that joined.</summary>
    PeerKeyRefused,
}

/// <summary>A voice call failed; <see cref="Kind"/> says how.</summary>
public sealed class VoiceException(VoiceErrorKind kind, string message, Exception? innerException = null)
    : WavvonException(message, innerException)
{
    /// <summary>What went wrong.</summary>
    public VoiceErrorKind Kind { get; } = kind;
}
