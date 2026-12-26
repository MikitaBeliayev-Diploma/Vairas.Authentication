namespace Vairas.Authentication.Security.Passwords;

/// <summary>The attempts counted for one address and operation until the window ends.</summary>
internal sealed class ThrottleBucket(DateTimeOffset until)
{
    public DateTimeOffset Until { get; } = until;
    public int Count { get; set; }
}
