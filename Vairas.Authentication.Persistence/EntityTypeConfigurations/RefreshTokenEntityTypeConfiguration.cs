namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class RefreshTokenEntityTypeConfiguration : IEntityTypeConfiguration<RefreshToken>
{
    public void Configure(EntityTypeBuilder<RefreshToken> builder)
    {
        builder.ToTable(RefreshTokenMetadata.TableName);
        builder.HasKey(x => x.RefreshTokenId);
        builder.HasAlternateKey(x => new { x.RefreshTokenId, x.SessionId });
        builder.HasOne<AuthSession>().WithMany().HasForeignKey(x => x.SessionId).OnDelete(DeleteBehavior.NoAction);
        // A successor belongs to the same session as the token it replaced.
        builder
            .HasOne<RefreshToken>()
            .WithMany()
            .HasForeignKey(x => new { x.ParentTokenId, x.SessionId })
            .HasPrincipalKey(x => new { x.RefreshTokenId, x.SessionId })
            .OnDelete(DeleteBehavior.NoAction);
        builder.HasIndex(x => x.SecretDigest).IsUnique();
        builder.HasIndex(x => new { x.ParentTokenId, x.SessionId }).IsUnique();
        builder
            .HasIndex(x => x.SessionId, RefreshTokenMetadata.LiveTokenIndex)
            .IsUnique()
            .HasFilter("consumed_at IS NULL AND revoked_at IS NULL");
        builder
            .HasIndex(x => x.SessionId, RefreshTokenMetadata.RootTokenIndex)
            .IsUnique()
            .HasFilter("parent_token_id IS NULL");
        builder.Property(x => x.SecretDigest).HasMaxLength(RefreshTokenMetadata.SecretDigestLength);
        builder.Property(x => x.CreatedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
