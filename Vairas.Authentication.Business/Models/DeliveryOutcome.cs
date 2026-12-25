namespace Vairas.Authentication.Business.Models;

/// <summary>How one attempt to send a letter ended.</summary>
public enum DeliveryOutcome
{
    Sent,

    /// <summary>The letter certainly did not leave; it may be tried again.</summary>
    Retry,
    Failed,

    /// <summary>The connection broke after the letter was handed over; it is not sent again.</summary>
    Unknown,
    Superseded,
}
