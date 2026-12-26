namespace Vairas.Authentication.Business.Models;

/// <summary>
/// What the mail worker needs to write one letter. It is stored encrypted as JSON in the delivery queue, so the
/// property names and the text form of the purpose must not change.
/// </summary>
public sealed record ChallengeMail(
    string Recipient,
    [property: JsonConverter(typeof(JsonStringEnumConverter<ChallengePurpose>))] ChallengePurpose Purpose,
    string Token
);
