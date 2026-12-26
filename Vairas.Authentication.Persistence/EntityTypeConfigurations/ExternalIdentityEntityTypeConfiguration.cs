namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class ExternalIdentityEntityTypeConfiguration : IEntityTypeConfiguration<ExternalIdentity>
{
    public void Configure(EntityTypeBuilder<ExternalIdentity> builder)
    {
        builder.ToTable(ExternalIdentityMetadata.TableName);
        builder.HasKey(x => x.ExternalIdentityId);
        builder.HasIndex(x => new { x.Issuer, x.Subject }).IsUnique();
        builder.HasOne<Identity>().WithMany().HasForeignKey(x => x.IdentityId).OnDelete(DeleteBehavior.NoAction);
        builder.Property(x => x.Issuer).HasMaxLength(ExternalIdentityMetadata.IssuerMaxLength);
        builder.Property(x => x.Subject).HasMaxLength(ExternalIdentityMetadata.SubjectMaxLength);
        builder.Property(x => x.LinkedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
