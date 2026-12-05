"""Operaciones administrativas locales que no se exponen por HTTP."""
import argparse
import getpass
import os
import warnings
from pathlib import Path

from .admin import AdminStore


def main():
    parser = argparse.ArgumentParser(description="Gestionar la cuenta administrativa local")
    parser.add_argument("--db", type=Path, default=Path(__file__).parents[1] / "data/admin.sqlite3")
    args = parser.parse_args()
    username = input("Usuario administrativo: ").strip()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Contraseña (mínimo 12 caracteres): ")
            confirm = getpass.getpass("Repite la contraseña: ")
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt) as error:
        raise SystemExit("No se pudo leer una contraseña sin eco; operación cancelada") from error
    if password != confirm:
        raise SystemExit("Las contraseñas no coinciden")
    previous_umask = os.umask(0o077)
    try:
        admin = AdminStore(args.db)
        try:
            admin.create_admin(username, password)
        finally:
            admin.close()
    except ValueError as error:
        raise SystemExit(str(error)) from error
    finally:
        os.umask(previous_umask)
    print("Cuenta administrativa creada. Inicia sesión mediante el origen HTTPS configurado.")


if __name__ == "__main__":
    main()
