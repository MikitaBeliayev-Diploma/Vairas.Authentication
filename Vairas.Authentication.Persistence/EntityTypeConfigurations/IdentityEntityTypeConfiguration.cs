namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class IdentityEntityTypeConfiguration : IEntityTypeConfiguration<Identity>
{
    public void Configure(EntityTypeBuilder<Identity> builder)
    {
        builder.ToTable(IdentityMetadata.TableName);
        builder.HasKey(x => x.IdentityId);
        builder.HasIndex(x => x.LoginEmail).IsUnique();
        builder.Property(x => x.LoginEmail).HasMaxLength(IdentityMetadata.LoginEmailMaxLength);
        builder
            .Property(x => x.SecurityState)
            .HasConversion<string>()
            .HasMaxLength(IdentityMetadata.SecurityStateMaxLength)
            .HasDefaultValue(SecurityState.Enabled);
        builder.Property(x => x.CredentialRevision).HasDefaultValue(1L);
        builder.Property(x => x.CreatedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
