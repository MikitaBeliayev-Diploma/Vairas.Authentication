namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class AuthOperationEntityTypeConfiguration : IEntityTypeConfiguration<AuthOperation>
{
    public void Configure(EntityTypeBuilder<AuthOperation> builder)
    {
        builder.ToTable(AuthOperationMetadata.TableName);
        builder.HasKey(x => x.OperationId);
        builder
            .HasOne<AuthSession>()
            .WithMany()
            .HasForeignKey(x => new { x.SourceSessionId, x.IdentityId })
            .HasPrincipalKey(x => new { x.SessionId, x.IdentityId })
            .OnDelete(DeleteBehavior.NoAction);
        builder.Property(x => x.Fingerprint).HasMaxLength(AuthOperationMetadata.FingerprintLength);
    }
}
