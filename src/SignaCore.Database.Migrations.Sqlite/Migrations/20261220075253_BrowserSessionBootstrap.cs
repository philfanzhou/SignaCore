using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SignaCore.Database.Migrations.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class BrowserSessionBootstrap : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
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
                    challenge = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    source_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    account_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    credential_id = table.Column<Guid>(type: "TEXT", nullable: false),
                    sms = table.Column<bool>(type: "INTEGER", nullable: false),
                    auth_time = table.Column<long>(type: "INTEGER", nullable: false)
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
                name: "IX_browser_session_tickets_auth_time",
                table: "browser_session_tickets",
                column: "auth_time");

            migrationBuilder.CreateIndex(
                name: "IX_browser_session_trusts_target_id",
                table: "browser_session_trusts",
                column: "target_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Older binaries cannot enforce source restrictions.
            migrationBuilder.Sql("UPDATE identity_sessions SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000000, revocation_reason = 'Logout' WHERE browser_source_id IS NOT NULL AND revoked_at IS NULL");
            migrationBuilder.DropTable(
                name: "browser_session_tickets");

            migrationBuilder.DropTable(
                name: "browser_session_trusts");

            migrationBuilder.DropColumn(
                name: "browser_source_id",
                table: "identity_sessions");
        }
    }
}
