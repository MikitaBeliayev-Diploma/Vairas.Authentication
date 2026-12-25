namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class AuthSessionEntityTypeConfiguration : IEntityTypeConfiguration<AuthSession>
{
    public void Configure(EntityTypeBuilder<AuthSession> builder)
    {
        builder.ToTable(AuthSessionMetadata.TableName);
        builder.HasKey(x => x.SessionId);
        // Lets other tables reference a session together with its identity, so a row can never name a session of
        // someone else.
        builder.HasAlternateKey(x => new { x.SessionId, x.IdentityId });
        builder.HasOne<Identity>().WithMany().HasForeignKey(x => x.IdentityId).OnDelete(DeleteBehavior.NoAction);
        builder
            .Property(x => x.AuthMethod)
            .HasConversion<string>()
            .HasMaxLength(AuthSessionMetadata.AuthMethodMaxLength);
        builder
            .Property(x => x.RevocationReason)
            .HasConversion<string>()
            .HasMaxLength(AuthSessionMetadata.RevocationReasonMaxLength);
        builder.Property(x => x.CreatedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
