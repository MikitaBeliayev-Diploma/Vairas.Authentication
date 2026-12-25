namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class SecurityEventEntityTypeConfiguration : IEntityTypeConfiguration<SecurityEvent>
{
    public void Configure(EntityTypeBuilder<SecurityEvent> builder)
    {
        builder.ToTable(SecurityEventMetadata.TableName);
        builder.HasKey(x => x.EventId);
        builder.HasOne<Identity>().WithMany().HasForeignKey(x => x.IdentityId).OnDelete(DeleteBehavior.NoAction);
        builder
            .HasOne<AuthSession>()
            .WithMany()
            .HasForeignKey(x => new { x.SessionId, x.IdentityId })
            .HasPrincipalKey(x => new { x.SessionId, x.IdentityId })
            .OnDelete(DeleteBehavior.NoAction);
        builder.HasIndex(x => new { x.IdentityId, x.OccurredAt });
        builder.Property(x => x.EventType).HasMaxLength(SecurityEventMetadata.EventTypeMaxLength);
        builder.Property(x => x.OutcomeCode).HasMaxLength(SecurityEventMetadata.OutcomeCodeMaxLength);
        builder.Property(x => x.OccurredAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
