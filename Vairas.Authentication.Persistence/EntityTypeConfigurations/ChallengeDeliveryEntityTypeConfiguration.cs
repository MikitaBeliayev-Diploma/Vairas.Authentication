namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class ChallengeDeliveryEntityTypeConfiguration : IEntityTypeConfiguration<ChallengeDelivery>
{
    public void Configure(EntityTypeBuilder<ChallengeDelivery> builder)
    {
        builder.ToTable(ChallengeDeliveryMetadata.TableName);
        builder.HasKey(x => x.DeliveryId);
        builder
            .HasOne<AccountChallenge>()
            .WithMany()
            .HasForeignKey(x => x.ChallengeId)
            .OnDelete(DeleteBehavior.NoAction);
        builder.HasIndex(x => x.ChallengeId).IsUnique();
        // The worker only ever looks for letters that are waiting.
        builder.HasIndex(x => x.NextAttemptAt).HasFilter($"status = '{nameof(DeliveryStatus.Pending)}'");
        builder.Property(x => x.Status).HasConversion<string>().HasMaxLength(ChallengeDeliveryMetadata.StatusMaxLength);
        builder.Property(x => x.LastErrorCode).HasMaxLength(ChallengeDeliveryMetadata.LastErrorCodeMaxLength);
    }
}
