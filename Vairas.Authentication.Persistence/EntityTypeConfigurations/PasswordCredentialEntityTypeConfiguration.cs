namespace Vairas.Authentication.Persistence.EntityTypeConfigurations;

public sealed class PasswordCredentialEntityTypeConfiguration : IEntityTypeConfiguration<PasswordCredential>
{
    public void Configure(EntityTypeBuilder<PasswordCredential> builder)
    {
        builder.ToTable(PasswordCredentialMetadata.TableName);
        builder.HasKey(x => x.IdentityId);
        builder.HasOne<Identity>().WithMany().HasForeignKey(x => x.IdentityId).OnDelete(DeleteBehavior.NoAction);
        builder.Property(x => x.ChangedAt).HasDefaultValueSql(SqlDefaults.CurrentTime);
    }
}
