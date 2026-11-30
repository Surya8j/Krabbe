"""Bootstrap CLI: `python -m app.cli create-admin`.

Used to create the first admin user without going through the auth UI.
Same command can recover access if everyone is locked out.
"""
from datetime import datetime, timezone
import getpass

import typer
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import User
from app.services.auth_service import (
    hash_password,
    validate_password_complexity,
)


cli = typer.Typer(add_completion=False, help="CVE Threat Hunter admin CLI")


@cli.command("create-admin")
def create_admin(
    username: str = typer.Argument(None, help="Admin username"),
    email: str = typer.Argument("", help="Admin email (optional)"),
    password: str = typer.Option("", "--password", "-p",
                                  help="Read from prompt if not given"),
    force: bool = typer.Option(False, "--force",
                                help="Overwrite if user already exists"),
):
    """Create or replace an admin user."""
    if not username:
        username = typer.prompt("Username")
    if not password:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm: ")
        if password != confirm:
            typer.echo("Passwords do not match.", err=True)
            raise typer.Exit(1)

    err = validate_password_complexity(password)
    if err:
        typer.echo(f"Password rejected: {err}", err=True)
        raise typer.Exit(1)

    db: Session = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == username).one_or_none()
        if existing and not force:
            typer.echo(f"User {username!r} already exists. Use --force to overwrite.",
                       err=True)
            raise typer.Exit(1)
        if existing:
            existing.password_hash = hash_password(password)
            existing.password_changed_at = datetime.now(timezone.utc).replace(tzinfo=None)
            existing.email = email or existing.email
            existing.role = "admin"
            existing.is_active = True
            existing.must_change_password = False
            existing.failed_login_count = 0
            existing.locked_until = None
            db.commit()
            typer.echo(f"Admin user {username!r} updated.")
        else:
            u = User(
                username=username,
                email=email or None,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
                must_change_password=False,
            )
            db.add(u)
            db.commit()
            typer.echo(f"Admin user {username!r} created.")
    finally:
        db.close()


@cli.command("list-users")
def list_users():
    db: Session = SessionLocal()
    try:
        rows = db.query(User).order_by(User.id).all()
        for r in rows:
            typer.echo(f"{r.id:>3}  {r.username:<20} {r.role:<10} "
                       f"{'active' if r.is_active else 'INACTIVE'}  {r.email or ''}")
    finally:
        db.close()


if __name__ == "__main__":
    cli()
