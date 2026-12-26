namespace Vairas.Authentication.Business.Constants;

/// <summary>Why a letter was not delivered, as stored with the delivery.</summary>
public static class DeliveryErrorCodes
{
    public const string LeaseExpired = "LEASE_EXPIRED";
    public const string PayloadUnavailable = "PAYLOAD_UNAVAILABLE";
    public const string SmtpOutcomeUnknown = "SMTP_OUTCOME_UNKNOWN";
    public const string SmtpPermanentRejection = "SMTP_PERMANENT_REJECTION";
    public const string SmtpTemporaryRejection = "SMTP_TEMPORARY_REJECTION";
    public const string SmtpUnavailable = "SMTP_UNAVAILABLE";
}
