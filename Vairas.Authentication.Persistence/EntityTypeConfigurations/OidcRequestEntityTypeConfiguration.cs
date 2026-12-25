namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class OidcRequestEntityTypeConfiguration : IEntityTypeConfiguration<OidcRequest>
{
    public void Configure(EntityTypeBuilder<OidcRequest> builder)
    {
        builder.ToTable(OidcRequestMetadata.TableName);
        builder.HasKey(x => x.RequestId);
        builder.HasIndex(x => x.StateDigest).IsUnique();
        builder
            .HasOne<AuthSession>()
            .WithMany()
            .HasForeignKey(x => new { x.LinkSessionId, x.LinkIdentityId })
            .HasPrincipalKey(x => new { x.SessionId, x.IdentityId })
            .OnDelete(DeleteBehavior.NoAction);
        builder.Property(x => x.Purpose).HasConversion<string>().HasMaxLength(OidcRequestMetadata.PurposeMaxLength);
        builder.Property(x => x.Issuer).HasMaxLength(OidcRequestMetadata.IssuerMaxLength);
        builder.Property(x => x.StateDigest).HasMaxLength(OidcRequestMetadata.DigestLength);
        builder.Property(x => x.BrowserDigest).HasMaxLength(OidcRequestMetadata.DigestLength);
        builder.Property(x => x.NonceDigest).HasMaxLength(OidcRequestMetadata.DigestLength);
        builder.Property(x => x.RedirectUri).HasMaxLength(OidcRequestMetadata.RedirectUriMaxLength);
        builder.Property(x => x.CreatedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
