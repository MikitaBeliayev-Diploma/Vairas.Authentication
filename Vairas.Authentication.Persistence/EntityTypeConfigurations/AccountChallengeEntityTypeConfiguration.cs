namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class AccountChallengeEntityTypeConfiguration : IEntityTypeConfiguration<AccountChallenge>
{
    public void Configure(EntityTypeBuilder<AccountChallenge> builder)
    {
        builder.ToTable(AccountChallengeMetadata.TableName);
        builder.HasKey(x => x.ChallengeId);
        builder.HasOne<Identity>().WithMany().HasForeignKey(x => x.IdentityId).OnDelete(DeleteBehavior.NoAction);
        builder.HasIndex(x => x.SecretDigest).IsUnique();
        builder
            .HasIndex(x => new { x.IdentityId, x.Purpose })
            .IsUnique()
            .HasDatabaseName(AccountChallengeMetadata.LiveChallengeIndex)
            .HasFilter("consumed_at IS NULL AND invalidated_at IS NULL");
        builder
            .Property(x => x.Purpose)
            .HasConversion<string>()
            .HasMaxLength(AccountChallengeMetadata.PurposeMaxLength);
        builder.Property(x => x.LoginEmail).HasMaxLength(AccountChallengeMetadata.LoginEmailMaxLength);
        builder.Property(x => x.SecretDigest).HasMaxLength(AccountChallengeMetadata.SecretDigestLength);
        builder.Property(x => x.CreatedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
