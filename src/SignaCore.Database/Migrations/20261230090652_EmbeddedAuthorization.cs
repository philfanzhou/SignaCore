using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SignaCore.Database.Migrations
{
    /// <inheritdoc />
    public partial class EmbeddedAuthorization : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "embedded_approvals",
                columns: table => new
                {
                    app_id = table.Column<Guid>(type: "uuid", nullable: false),
                    version = table.Column<Guid>(type: "uuid", nullable: false),
                    operator_id = table.Column<Guid>(type: "uuid", nullable: false),
                    approved_at = table.Column<DateTimeOffset>(type: "timestamptz", nullable: false),
                    reason = table.Column<string>(type: "text", nullable: false),
                    password = table.Column<bool>(type: "boolean", nullable: false),
                    sms = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_embedded_approvals", x => x.app_id);
                    table.ForeignKey(
                        name: "FK_embedded_approvals_app_registrations_app_id",
                        column: x => x.app_id,
                        principalTable: "app_registrations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "embedded_transactions",
                columns: table => new
                {
                    digest = table.Column<string>(type: "text", nullable: false),
                    app_id = table.Column<Guid>(type: "uuid", nullable: false),
                    approval = table.Column<Guid>(type: "uuid", nullable: false),
                    scope = table.Column<string>(type: "text", nullable: false),
                    nonce = table.Column<string>(type: "text", nullable: false),
                    challenge = table.Column<string>(type: "text", nullable: false),
                    close_challenge = table.Column<string>(type: "text", nullable: false),
                    step = table.Column<string>(type: "text", nullable: true),
                    attempts = table.Column<int>(type: "integer", nullable: false),
                    code = table.Column<string>(type: "text", nullable: true),
                    account_id = table.Column<Guid>(type: "uuid", nullable: true),
                    credential_id = table.Column<Guid>(type: "uuid", nullable: true),
                    credential_version = table.Column<string>(type: "text", nullable: true),
                    phone = table.Column<string>(type: "text", nullable: true),
                    sms = table.Column<bool>(type: "boolean", nullable: false),
                    ticket = table.Column<string>(type: "text", nullable: true),
                    source_session_id = table.Column<Guid>(type: "uuid", nullable: true),
                    session_id = table.Column<Guid>(type: "uuid", nullable: true),
                    auth_time = table.Column<DateTimeOffset>(type: "timestamptz", nullable: true),
                    expires = table.Column<DateTimeOffset>(type: "timestamptz", nullable: false),
                    retain_until = table.Column<DateTimeOffset>(type: "timestamptz", nullable: false),
                    closed = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_embedded_transactions", x => x.digest);
                });

            migrationBuilder.CreateTable(
                name: "embedded_trusts",
                columns: table => new
                {
                    source_id = table.Column<Guid>(type: "uuid", nullable: false),
                    target_id = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_embedded_trusts", x => new { x.source_id, x.target_id });
                    table.ForeignKey(
                        name: "FK_embedded_trusts_app_registrations_source_id",
                        column: x => x.source_id,
                        principalTable: "app_registrations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_embedded_trusts_app_registrations_target_id",
                        column: x => x.target_id,
                        principalTable: "app_registrations",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_embedded_transactions_code",
                table: "embedded_transactions",
                column: "code",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_embedded_transactions_retain_until",
                table: "embedded_transactions",
                column: "retain_until");

            migrationBuilder.CreateIndex(
                name: "IX_embedded_transactions_session_id",
                table: "embedded_transactions",
                column: "session_id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_embedded_transactions_source_session_id",
                table: "embedded_transactions",
                column: "source_session_id");

            migrationBuilder.CreateIndex(
                name: "IX_embedded_trusts_target_id",
                table: "embedded_trusts",
                column: "target_id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "embedded_approvals");

            migrationBuilder.DropTable(
                name: "embedded_transactions");

            migrationBuilder.DropTable(
                name: "embedded_trusts");
        }
    }
}
