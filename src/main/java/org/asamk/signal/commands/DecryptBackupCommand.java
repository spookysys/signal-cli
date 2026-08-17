package org.asamk.signal.commands;

import net.sourceforge.argparse4j.inf.Namespace;
import net.sourceforge.argparse4j.inf.Subparser;

import org.asamk.signal.OutputType;
import org.asamk.signal.commands.exceptions.CommandException;
import org.asamk.signal.commands.exceptions.IOErrorException;
import org.asamk.signal.commands.exceptions.UserErrorException;
import org.asamk.signal.manager.Manager;
import org.asamk.signal.output.JsonWriter;
import org.asamk.signal.output.OutputWriter;
import org.asamk.signal.output.PlainTextWriter;

import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.SequencedCollection;

/**
 * Decrypt a Signal message backup made for this account and export it as JSON
 * lines: the {@code main} file of a Signal Android "local backup"
 * ({@code signal-backup-YYYY-MM-DD-…/main}) or a link-and-sync transfer
 * archive. Uses the account's own backup key (account entropy pool) unless
 * {@code --backup-key} is given. Works from the CLI and over JSON-RPC.
 */
public class DecryptBackupCommand implements JsonRpcLocalCommand {

    @Override
    public String getName() {
        return "decryptBackup";
    }

    @Override
    public SequencedCollection<OutputType> getSupportedOutputTypes() {
        return List.of(OutputType.PLAIN_TEXT, OutputType.JSON);
    }

    @Override
    public void attachToSubparser(final Subparser subparser) {
        subparser.help("Decrypt a Signal message backup (local backup 'main' file or link-and-sync archive) for this account and export it as JSON lines.");
        subparser.addArgument("--file").required(true).help("Encrypted backup file (e.g. signal-backup-…/main).");
        subparser.addArgument("--out").required(true).help("Output JSON lines file (also writes <out>.binproto and <out>.groups.json).");
        subparser.addArgument("--backup-key")
                .help("Override the key: the 64-character backup key phrase (account entropy pool) or 64 hex chars. Default: this account's own key.");
    }

    @Override
    public void handleCommand(
            final Namespace ns,
            final Manager m,
            final OutputWriter outputWriter
    ) throws CommandException {
        final var file = new File(ns.getString("file"));
        final var out = new File(ns.getString("out"));
        if (!file.isFile()) {
            throw new UserErrorException("Backup file not found: " + file);
        }
        try {
            m.decryptLocalBackup(file, out, ns.getString("backup-key"));
        } catch (IOException e) {
            throw new IOErrorException("Decrypting backup failed: " + e.getMessage(), e);
        }
        switch (outputWriter) {
            case PlainTextWriter writer -> writer.println("Exported to {}", out.getPath());
            case JsonWriter writer -> writer.write(Map.of("out", out.getPath(),
                    "binproto", out.getPath() + ".binproto",
                    "groups", out.getPath() + ".groups.json"));
        }
    }
}
