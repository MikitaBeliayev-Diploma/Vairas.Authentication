namespace Vairas.Authentication.Domain.Entities;

/// <summary>What an emailed one-time link lets its holder do.</summary>
public enum ChallengePurpose
{
    VerifyEmail,
    ResetPassword,
}
