using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SignaCore.Database.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class RetireDirectGrants : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Fail closed if a deployment skipped the direct-grant cutoff.
            migrationBuilder.Sql(
                """
                CREATE TEMP TABLE direct_grant_cutoff (remaining INTEGER CHECK (remaining = 0));
                INSERT INTO direct_grant_cutoff
                    SELECT COUNT(*) FROM refresh_tokens
                    WHERE identity_session_id IS NULL AND NOT is_revoked AND expires_at > (CAST(strftime('%s','now') AS INTEGER) * 1000000);
                DROP TABLE direct_grant_cutoff;
                UPDATE identity_sessions SET revoked_at = (CAST(strftime('%s','now') AS INTEGER) * 1000000), revocation_reason = 'logout'
                    WHERE browser_source_id IS NOT NULL AND revoked_at IS NULL;
                UPDATE refresh_tokens SET is_revoked = TRUE
                    WHERE identity_session_id IN (SELECT id FROM identity_sessions WHERE browser_source_id IS NOT NULL);
                DELETE FROM refresh_tokens WHERE identity_session_id IS NULL;
                """);

            migrationBuilder.DropTable(
                name: "browser_session_tickets");

            migrationBuilder.DropTable(
                name: "browser_session_trusts");

            migrationBuilder.DropIndex(
                name: "IX_refresh_tokens_ldap_credential_id",
                table: "refresh_tokens");

            migrationBuilder.DropIndex(
                name: "IX_refresh_tokens_sms_user_login_id",
                table: "refresh_tokens");

            migrationBuilder.DropIndex(
                name: "IX_refresh_tokens_wechat_user_login_id",
                table: "refresh_tokens");

            migrationBuilder.DropCheckConstraint(
                name: "CK_refresh_tokens_family_marker",
                table: "refresh_tokens");

            migrationBuilder.DropColumn(
                name: "ldap_credential_id",
                table: "refresh_tokens");

            migrationBuilder.DropColumn(
                name: "sms_user_login_id",
                table: "refresh_tokens");

            migrationBuilder.DropColumn(
                name: "source_app_id",
                table: "refresh_tokens");

            migrationBuilder.DropColumn(
                name: "wechat_user_login_id",
                table: "refresh_tokens");

            migrationBuilder.DropColumn(
                name: "browser_source_id",
                table: "identity_sessions");

            migrationBuilder.AlterColumn<string>(
                name: "scope",
                table: "refresh_tokens",
                type: "TEXT",
                maxLength: 32,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "TEXT",
                oldMaxLength: 32,
                oldNullable: true);

            migrationBuilder.AlterColumn<Guid>(
                name: "identity_session_id",
                table: "refresh_tokens",
                type: "TEXT",
                nullable: false,
                oldClrType: typeof(Guid),
                oldType: "TEXT",
                oldNullable: true);

            migrationBuilder.AlterColumn<long>(
                name: "auth_time",
                table: "refresh_tokens",
                type: "INTEGER",
                nullable: false,
                oldClrType: typeof(long),
                oldType: "INTEGER",
                oldNullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<string>(
                name: "scope",
                table: "refresh_tokens",
                type: "TEXT",
                maxLength: 32,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "TEXT",
                oldMaxLength: 32);

            migrationBuilder.AlterColumn<Guid>(
                name: "identity_session_id",
                table: "refresh_tokens",
                type: "TEXT",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "TEXT");

            migrationBuilder.AlterColumn<long>(
                name: "auth_time",
                table: "refresh_tokens",
                type: "INTEGER",
                nullable: true,
                oldClrType: typeof(long),
                oldType: "INTEGER");

            migrationBuilder.AddColumn<Guid>(
                name: "ldap_credential_id",
                table: "refresh_tokens",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "sms_user_login_id",
                table: "refresh_tokens",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "source_app_id",
                table: "refresh_tokens",
                type: "TEXT",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "wechat_user_login_id",
                table: "refresh_tokens",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "browser_source_id",
                table: "identity_sessions",
                type: "TEXT",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "browser_session_tickets",
                columns: table => new
                {
                    digest = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    account_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    auth_time = table.Column<long>(type: "INTEGER", nullable: false),
                    challenge = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    credential_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    sms = table.Column<bool>(type: "INTEGER", nullable: false),
                    source_id = table.Column<Guid>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_browser_session_tickets", x => x.digest);
                });

            migrationBuilder.CreateTable(
                name: "browser_session_trusts",
                columns: table => new
                {
                    source_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    target_id = table.Column<Guid>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_browser_session_trusts", x => new { x.source_id, x.target_id });
                    table.ForeignKey(
                        name: "FK_browser_session_trusts_app_registrations_source_id",
                        column: x => x.source_id,
                        principalTable: "app_registrations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_browser_session_trusts_app_registrations_target_id",
                        column: x => x.target_id,
                        principalTable: "app_registrations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_refresh_tokens_ldap_credential_id",
                table: "refresh_tokens",
                column: "ldap_credential_id");

            migrationBuilder.CreateIndex(
                name: "IX_refresh_tokens_sms_user_login_id",
                table: "refresh_tokens",
                column: "sms_user_login_id");

            migrationBuilder.CreateIndex(
                name: "IX_refresh_tokens_wechat_user_login_id",
                table: "refresh_tokens",
                column: "wechat_user_login_id");

            migrationBuilder.AddCheckConstraint(
                name: "CK_refresh_tokens_family_marker",
                table: "refresh_tokens",
                sql: "(identity_session_id IS NULL AND scope IS NULL AND auth_time IS NULL AND consumed_at IS NULL AND parent_id IS NULL) OR (identity_session_id IS NOT NULL AND scope IS NOT NULL AND auth_time IS NOT NULL)");

            migrationBuilder.CreateIndex(
                name: "IX_browser_session_tickets_auth_time",
                table: "browser_session_tickets",
                column: "auth_time");

            migrationBuilder.CreateIndex(
                name: "IX_browser_session_trusts_target_id",
                table: "browser_session_trusts",
                column: "target_id");
        }
    }
}
