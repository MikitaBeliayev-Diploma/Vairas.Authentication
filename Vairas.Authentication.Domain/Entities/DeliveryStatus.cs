namespace Vairas.Authentication.Domain.Entities;

public enum DeliveryStatus
{
    Pending,

    /// <summary>Leased by a worker that is talking to the mail server.</summary>
    Sending,
    Sent,
    Failed,

    /// <summary>The mail server may or may not have accepted the letter; it is not sent again.</summary>
    Unknown,

    /// <summary>The challenge was replaced, consumed or became stale before the letter left.</summary>
    Superseded,
    Expired,
}
