import getpass
import sys
import os
import subprocess
from file_locker import FileLocker
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from auditor import PasswordAuditor
from clipboard  import SecureClipboard
from crypto_engine import PasswordGenerator, PasswordPolicy
from database import VaultDatabase

console = Console()

def display_audit_report(password: str, report):
    color = {
        "VERY STRONG": "bold green",
        "STRONG": "green",
        "MODERATE": "yellow",
        "WEAK": "red",
        "VERY WEAK": "bold red",
        "COMPROMISED": "bold white on red",
    }.get(report.strength_label, "white")

    table = Table(show_header = False, box = None, padding = (0, 2))
    table.add_row("[bold]Generated Secret:[/bold]", f"[cyan]{password}[/cyan]")
    table.add_row("[bold]Strength Rating:[/bold]", f"[{color}]{report.strength_label}[/{color}]")
    table.add_row("[bold]Entropy:[/bold]", f"{report.entropy_bits} bits (Pool: {report.pool_size} chars, Length: {report.length})")
    table.add_row("[bold]Est. Crack Time:[/bold]", report.crack_time_estimate)

    if report.breach_count is None:
        breach_str = "[dim]Skipped or offline[/dim]"
    elif report.breach_count == 0:
        breach_str = "[green]0 breaches found (Clean, noice)[/green]"
    else:
        breach_str = f"[bold red]PWNED ({report.breach_count:,} times)[/bold red]"
    table.add_row("[bold]HIBP Breach Check:[/bold]", breach_str)
    console.print(Panel(table, title = "Security Audit Report", border_style = "blue"))

    for warning in report.warnings:
        console.print(f"  [bold yellow] Warning:[/bold yellow] {warning}")

def flow_generate_random(vault: VaultDatabase):
    console.print("\n[bold cyan]--- Eri's very cool and kawaii Password Generator ---[/bold cyan]")
    length = IntPrompt.ask("Password length", default = 20)
    min_upper = IntPrompt.ask("Minimum uppercase letters", default = 2)
    min_lower = IntPrompt.ask("Minimum lowercase letters", default = 2)
    min_digits = IntPrompt.ask("Minimum digits", default = 2)
    min_symbols = IntPrompt.ask("Minimum symbols", default = 2)
    exclude_ambiguous = Confirm.ask("Exclude ambigous characters (0, O, 1, l, I)?", default = True)
    check_breach = Confirm.ask("Verify against Have I Been Pwned API?", default = True)

    policy = PasswordPolicy(
        length = length,
        min_upper=min_upper,
        min_lower=min_lower,
        min_digits=min_digits,
        min_symbols=min_symbols,
        exclude_ambiguous=exclude_ambiguous,
    )

    try:
        password = PasswordGenerator.generate_random(policy)
    except ValueError as e:
        console.print(f"[bold red]Policy Error:[/bold red] {e}")
        return

    report = PasswordAuditor.audit(password, check_breaches=check_breach)
    display_audit_report(password, report)
    post_generation_actions(vault, password)

def flow_generate_passphrase(vault: VaultDatabase):
    console.print("\n[bold cyan]--- Diceware Passphrase Generator :3 ---[/bold cyan]")
    num_words = IntPrompt.ask("Number of words", default=5)
    separator = Prompt.ask("Word separator", default="-")
    capitalize = Confirm.ask("Capitalize words?", default=True)
    include_number = Confirm.ask("Append random number to one word?", default=True)
    check_breach = Confirm.ask("Verify against Have I Been Pwned API?", default=True)

    try:
        passphrase = PasswordGenerator.generate_passphrase(
            num_words=num_words,
            separator=separator,
            capitalize=capitalize,
            include_number=include_number,
        )
    except ValueError as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        return

    report = PasswordAuditor.audit(passphrase, check_breaches=check_breach)
    display_audit_report(passphrase, report)
    post_generation_actions(vault, passphrase)

def post_generation_actions(vault: VaultDatabase, secret: str):
    if Confirm.ask("Copy to cliboard (auto-wipes in 20 seconds)?", default=True):
        if SecureClipboard.copy_with_auto_wipe(secret, timeout_seconds=20):
            console.print("[green] :) Copied to clipboard. Will auto-clear in 20s. [/green]")
        else:
            console.print("[yellow] Clipboard unavailable in this environment. [/yellow]")

    if Confirm.ask("Save this password to your encrypted vault?", default=False):
        service = Prompt.ask("Service / Website name")
        username = Prompt.ask("Username / Email")
        notes = Prompt.ask("Optional notes", default="")
        vault.add_entry(service, username, secret, notes)
        console.print(f"[bold green] Saved entry for '{service}' to vault.[/bold green]")

def flow_audit_existing():
    console.print("\n[bold cyan]--- Audit an Exsisting Password ---[/bold cyan]")
    candidate = getpass.getpass("Enter the password to audit: ")
    if not candidate:
        console.print("[yellow]No password entered.[/yellow]")
        return
    check_breach = Confirm.ask("Check Have I Been Pwned database?", default=True)
    report = PasswordAuditor.audit(candidate, check_breaches=check_breach)
    display_audit_report("*" * len(candidate), report)

def flow_view_vault(vault: VaultDatabase):
    console.print("\n[bold cyan]--- Encrypted Vault Entries ---[/bold cyan]")
    query = Prompt.ask("Filter by Service/username (leave blank for all)", default="")
    entries = vault.list_entries(query)

    if not entries:
        console.print("[yellow]No matching entries found.[/yellow]")
        return

    table = Table(title=f"Vault Records ({len(entries)})")
    table.add_column("ID", style="dim", width=4)
    table.add_column("Service", style="bold cyan")
    table.add_column("Username", style="green")
    table.add_column("Password", style="magenta")
    table.add_column("Notes", style="dim")
    table.add_column("Created", style="dim")

    reveal = Confirm.ask("Reveal passwords in terminal table?", default=False)
    for item in entries:
        pw_display = item["password"] if reveal else ":3****************:3" #cool password
        table.add_row(
            str(item["id"]),
            item["service"],
            item["username"],
            pw_display,
            item["notes"],
            item["created_at"]
        )

    console.print(table)

    action = Prompt.ask(
        "Action (c = copy password by ID, d = delete entry by ID, Enter = return)",
        default = ""
    ).lower()

    if action == "c":
        target_id = IntPrompt.ask("Enter the ID of the entry to copy")
        match = next((e for e in entries if e["id"] == target_id), None)
        if match and SecureClipboard.copy_with_auto_wipe(match["password"], 20):
            console.print(f"[green] Copied password for {match['service']}, it will clear in 20 seconds. [/green]")
        else:
            console.print("[red] Entry not found or clipboard failed. [/red]")
    elif action == "d":
        target_id = IntPrompt.ask("Enter the ID of the entry to delete")
        if Confirm.ask(f"Permanently delete entry ID #{target_id}? This cannot be undone.", default=False):
            if vault.delete_entry(target_id):
                console.print(f"[green] Entry ID #{target_id} deleted. [/green]")
            else:
                console.print("[red] Entry not found. [/red]")

def flow_lock_file():
    console.print("\n[bold cyan]--- Lock / Encrypt a File ---[/bold cyan]")
    file_path = Prompt.ask("Enter path to file (e.g., notes.txt)").strip('"').strip("'")
    password = getpass.getpass("Enter file encryption password: ")
    if len(password) < 8:
        console.print("[red]Password must be at least 8 characters.[/red]")
        return
    confirm_password = getpass.getpass("Confirm file encryption password: ")
    if password != confirm_password:
        console.print("[red]Passwords do not match.[/red]")
        return

    shred = Confirm.ask("Securely overwrite & delete original unencrypted file?", default = False)

    try:
        with console.status("[bold green]Encrypting file...[/bold green]"):
            locked_file = FileLocker.lock_file(file_path, password, shred_original = shred)
        console.print(f"[bold green]File locked successfully:[/bold green] {locked_file}")
    except (OSError, ValueError) as e:
        console.print(f"[bold red]Error locking file:[/bold red] {e}")


def flow_unlock_file():
    console.print("\n[bold cyan]--- Unlock / Decrypt a .vglock File ---[/bold cyan]")
    file_path = Prompt.ask("Enter path to .vglock file").strip('"').strip("'")
    password = getpass.getpass("Enter file decryption password: ")
    remove_locked = Confirm.ask("delete the .vglock file after successful unlock?", default = False)

    try:
        with console.status("[bold green]Decrypting file...[/bold green]"):
            unlocked_file = FileLocker.unlock_file(
                file_path,
                password,
                delete_locked=remove_locked,
            )
        console.print(f"[bold green]:) File unlocked successfully:[/bold green] {unlocked_file}")
    except (OSError, ValueError, PermissionError) as e:
        console.print(f"[bold red]Error unlocking file:[/bold red] {e}")

def flow_add_manual_entry(vault: VaultDatabase):
    console.print("\n[bold cyan]--- Add Existing Credential to Vault ---[/bold cyan]")
    service = Prompt.ask("Service / Website name")
    username = Prompt.ask("Username / Email")
    password = getpass.getpass("Password (hidden input): ")
    if not password:
        console.print("[red]Password cannot be empty.[/red]")
        return

    notes = Prompt.ask("Optional notes", default = "")

    report = PasswordAuditor.audit(password, check_breaches = False)
    if report.strength_label in ("VERY WEAK", "WEAK"):
        console.print(f"[yellow] Note: This password is rated {report.strength_label} ({report.entropy_bits} bits).[/yellow]")
        if not Confirm.ask("Save anyway?", default = True):
            return

    vault.add_entry(service, username, password, notes)
    console.print(f"[bold green] Saved entry for '{service}' to vault.[/bold green]")


def clear_terminal():
    command = ["cmd.exe", "/c", "cls"] if os.name == "nt" else ["clear"]
    subprocess.run(command, check=True)

def flow_secure_notes(vault: VaultDatabase):
    while True:
        console.print("\n[bold cyan]--- Encrypted Secure Notes & Recovery Codes ---[/bold cyan]")
        console.print("  [1] Creat New Secure Note")
        console.print("  [2] View / Read Saved Notes")
        console.print("  [3] Back to Main Menu")

        sub = Prompt.ask("Choose an option", choices = ["1", "2", "3",])

        if sub == "1":
            title = Prompt.ask("Note Title (e.g., GitHub 2FA Recovery Codes)")
            category = Prompt.ask("Category (e.g., Recovery Codes, Wi-Fi, Crypto, Personal)", default = "General")
            console.print("[dim]Enter note text below. Type 'END' on a new line when finished:[/dim]")

            lines = []
            while True:
                line = input()
                if line.strip() == "END":
                    break
                lines.append(line)

            content = "\n".join(lines).strip()
            if not content:
                console.print("[yellow]Empty note discarded.[/yellow]")
                continue

            vault.add_secure_note(title, category, content)
            console.print(f"[bold green]Encrypted note '{title}' saved to vault.[/bold green]")

        elif sub == "2":
            query = Prompt.ask("Filter by title / category (leave blank for all)", default = "")
            notes = vault.list_secure_notes(query)
            if not notes:
                console.print("[yellow]No secure notes found.[/yellow]")
                continue

            table = Table(title = f"Encrypted Notes ({len(notes)})")
            table.add_column("ID", style = "dim", width = 4)
            table.add_column("Title", style = "bold cyan")
            table.add_column("Category", style = "green")
            table.add_column("Created", style = "dim")

            for n in notes:
                table.add_row(str(n["id"]), n["title"], n["category"], n["created_at"])
            console.print(table)

            act = Prompt.ask(
                "Action (v = view note by ID, d = delete by ID, Enter = back)",
                default = ""
            ).lower().strip()

            if act == "v":
                target_id = IntPrompt.ask("Enter Note ID to read")
                match = next((n for n in notes if n["id"] == target_id), None)
                if match:
                    console.print(Panel(match["content"], title = f"{match['title']} ({match['category']})", border_style = "magenta"))
                    Prompt.ask("[dim]Press enter when done reading to wipe screen (not delete)[/dim]", default = "")
                    clear_terminal()
                    console.print("[dim]Screen cleared for security.[/dim]")
                else:
                    console.print("[red]Note ID not found.[/red]")

            elif act == "d":
                target_id = IntPrompt.ask("Enter Note ID to delete")
                if Confirm.ask(f"Permanently delete note #{target_id}?", default = False):
                    if vault.delete_secure_note(target_id):
                        console.print("[green]Note deleted.[/green]")
                    else:
                        console.print("[red]Note ID not found.[/red]")

        elif sub == "3":
            break


def flow_change_master_password(vault: VaultDatabase):
    console.print("\n[bold cyan]--- Change Master Password & Re-Key Vault ---[/bold cyan]")
    console.print("[yellow]Warning: This will re-encrypt every password and secure note with a new key.[/yellow]")

    current_pw = getpass.getpass("Enter CURRENT Master Password: ")
    new_pw1 = getpass.getpass("Enter NEW Master Password (min 12 chars): ")
    if len(new_pw1) < 12:
        console.print("[red]New master password must be at least 12 characters.[/red]")
        return

    new_pw2 = getpass.getpass("Confirm NEW Master Password: ")
    if new_pw1 != new_pw2:
        console.print("[red]New passwords do not match.[/red]")
        return
    if new_pw1 == current_pw:
        console.print("[yellow]New password is the same as your currebnt password.[/yellow]")
        return

    with console.status("[bold green]Deriving new key & re-encrypting vault...[/bold green]"):
        success = vault.change_master_password(current_pw, new_pw1)

    if success:
        console.print("[bold green]Master password changed and all vault records re-encrypted! :3[/bold green]")
    else:
        console.print("[bold red]Current master password was incorrect. No changes made.[/bold red]")


def authenticate_vault(vault: VaultDatabase):
    if not vault.is_initialized():
        console.print(Panel("Welcome to VaultGuard! Lets get you set up on that supa secure vault!", style="bold green"))
        while True:
            pw1 = getpass.getpass("Create a master password for your vault, (min 12 chars): ")
            if len(pw1) < 12:
                console.print("[red]Password too short. Please use at least 12 characters so you don't get hussed.[/red]")
                continue
            pw2 = getpass.getpass("Confirm Master Password: ")
            if pw1 != pw2:
                console.print("[red]Passwords do not match. Try again.[/red]")
                continue
            vault.initialize_vault(pw1)
            console.print("[bold green] Vault initialized and unlocked! Remember your master password, it cannot be recovered. [/bold green]")
            break

    else:
        for attempt in range(3):
            pw = getpass.getpass("Enter Master Password to unlock ze vault: ")
            if vault.unlock_vault(pw):
                console.print("[bold green] Vault unlocked! [/bold green]")
                return
            console.print(f"[red]Incorrect password. {2 - attempt} attempts remaining.[/red]")
        console.print("[bold red]Too many failed attempts. Exiting.[/bold red]")
        sys.exit(1)

def main():
    console.print(
        Panel.fit(
            "[bold white]VAULTGUARD[/bold white]\n[dim]Your supa dupa secure password manager and generator[/dim]",
            border_style="bright_blue",
        )
    )

    vault = VaultDatabase("vault.db")
    try:
        authenticate_vault(vault)

        while True:
            console.print("\n[bold cyan]--- Main Menu ---[/bold cyan]")
            console.print("1. Generate Random Password")
            console.print("2. Generate Diceware Passphrase")
            console.print("3. Audit an Existing Password")
            console.print("4. View Vault Entries")
            console.print("5. Enter a Vault Entry")
            console.print("6. Lock / Encrypt a File (.txt, .pdf, etc.)")
            console.print("7. Unlock / Decrypt a .vglock File")
            console.print("8. Encrypted Secure Notes & Recovery Codes")
            console.print("9. Change Master Password")
            console.print("10. Exit")

            choice = Prompt.ask(
                "Select an option",
                choices=["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"],
            )

            if choice == "1":
                flow_generate_random(vault)
            elif choice == "2":
                flow_generate_passphrase(vault)
            elif choice == "3":
                flow_audit_existing()
            elif choice == "4":
                flow_view_vault(vault)
            elif choice == "5":
                flow_add_manual_entry(vault)
            elif choice == "6":
                flow_lock_file()
            elif choice == "7":
                flow_unlock_file()
            elif choice == "8":
                flow_secure_notes(vault)
            elif choice == "9":
                flow_change_master_password(vault)
            elif choice == "10":
                console.print("[cyan]Bue baii, cya soon![/cyan]")
                break

    finally:
        vault.close()

if __name__ == "__main__":
    main()