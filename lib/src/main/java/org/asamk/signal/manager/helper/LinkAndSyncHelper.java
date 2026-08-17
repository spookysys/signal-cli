package org.asamk.signal.manager.helper;

import org.asamk.signal.manager.internal.SignalDependencies;
import org.signal.core.models.ServiceId.ACI;
import org.signal.libsignal.messagebackup.BackupJsonExporter;
import org.signal.libsignal.messagebackup.BackupKey;
import org.signal.libsignal.messagebackup.FrameExportResult;
import org.signal.libsignal.messagebackup.MessageBackupKey;
import org.signal.network.NetworkResult;
import org.signal.network.api.LinkDeviceApi;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.whispersystems.signalservice.api.link.TransferArchiveResponse;
import org.whispersystems.signalservice.api.messages.SignalServiceAttachmentRemoteId;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import kotlin.time.DurationKt;
import kotlin.time.DurationUnit;

/**
 * "Link and sync": after this device was linked with the transfer-archive
 * capability, the primary device builds an encrypted message-history archive,
 * uploads it as an attachment and publishes its location via
 * {@code PUT /v1/devices/transfer_archive}. The linked device long-polls
 * {@code GET /v1/devices/transfer_archive}, downloads the object from the CDN
 * and decrypts it with the ephemeral backup key from the provisioning message.
 * <p>
 * Archive format (Signal-Android {@code EncryptedBackupWriter}, "local or
 * linking" mode): {@code IV(16) ‖ AES-256-CBC/PKCS5(GZIP(varint-delimited
 * BackupInfo, Frame*)) ‖ HMAC-SHA256(32)} over everything before the MAC,
 * keys from {@code MessageBackupKey(ephemeralBackupKey, aci)}.
 * <p>
 * Output: the raw decrypted stream (length-delimited protobufs) is written to
 * {@code out.binproto}; a JSON rendering produced by libsignal's
 * {@link BackupJsonExporter} to {@code out}.
 */
public final class LinkAndSyncHelper {

    private static final Logger logger = LoggerFactory.getLogger(LinkAndSyncHelper.class);

    private static final int MAC_SIZE = 32;
    private static final int IV_SIZE = 16;
    private static final byte[] FORWARD_SECRECY_MAGIC = {'S', 'B', 'A', 'C', 'K', 'U', 'P', 0x01};
    private static final long MAX_ARCHIVE_BYTES = 8L * 1024 * 1024 * 1024;
    private static final int POLL_SECONDS = 60;
    private static final Pattern MASTER_KEY_JSON = Pattern.compile("\"masterKey\"\\s*:\\s*\"([A-Za-z0-9+/=]+)\"");

    private LinkAndSyncHelper() {
    }

    public static void downloadAndExport(
            final SignalDependencies dependencies,
            final ACI aci,
            final byte[] ephemeralBackupKey,
            final File out,
            final Duration maxWait
    ) throws IOException {
        final var response = waitForArchive(dependencies.getLinkDeviceApi(), maxWait);
        if (response == null) {
            throw new IOException("Timed out waiting for the primary device to upload the message history archive");
        }
        if (!response.getHasArchive()) {
            throw new IOException("Primary device did not upload a message history archive: " + response.getError());
        }
        final var cdn = response.getCdn();
        final var key = response.getKey();
        logger.info("Link and sync: archive available on cdn {} — downloading", cdn);

        final var encrypted = File.createTempFile("signal-transfer-archive", ".enc");
        try {
            try {
                dependencies.getPushServiceSocket()
                        .retrieveAttachment(cdn,
                                Map.of(),
                                new SignalServiceAttachmentRemoteId.V4(key),
                                encrypted,
                                MAX_ARCHIVE_BYTES,
                                null);
            } catch (org.whispersystems.signalservice.api.push.exceptions.MissingConfigurationException e) {
                throw new IOException("CDN " + cdn + " is not configured for this service environment", e);
            }
            logger.info("Link and sync: downloaded {} bytes, decrypting", encrypted.length());
            final MessageBackupKey backupKey;
            try {
                // MessageBackupKey(BackupKey, byte[]) takes the *backup id*
                // (16 bytes), which is derived from the key and our ACI.
                final var bk = new BackupKey(ephemeralBackupKey);
                backupKey = new MessageBackupKey(bk, bk.deriveBackupId(aci.getLibSignalAci()));
            } catch (org.signal.libsignal.zkgroup.InvalidInputException e) {
                throw new IOException("Invalid ephemeral backup key in provisioning message", e);
            }
            decryptAndExport(encrypted, backupKey, out);
        } finally {
            if (!encrypted.delete()) {
                logger.debug("Could not delete temp archive {}", encrypted);
            }
        }
    }

    /**
     * Long-poll the server until the primary publishes the archive (or an
     * error), giving up after {@code maxWait}. Returns null on timeout.
     */
    static TransferArchiveResponse waitForArchive(final LinkDeviceApi api, final Duration maxWait) throws IOException {
        final Method waitForPrimaryDevice;
        try {
            // Kotlin mangles the name because the parameter is the inline
            // value class kotlin.time.Duration; call it reflectively with the
            // raw duration value.
            waitForPrimaryDevice = LinkDeviceApi.class.getMethod("waitForPrimaryDevice-LRDsOJo", long.class);
        } catch (NoSuchMethodException e) {
            throw new IOException("LinkDeviceApi.waitForPrimaryDevice not available in this signal-service build", e);
        }
        final long rawTimeout = DurationKt.toDuration(POLL_SECONDS, DurationUnit.SECONDS);
        final var deadline = System.currentTimeMillis() + maxWait.toMillis();
        var attempts = 0;
        while (System.currentTimeMillis() < deadline) {
            attempts++;
            final NetworkResult<?> result;
            try {
                result = (NetworkResult<?>) waitForPrimaryDevice.invoke(api, rawTimeout);
            } catch (ReflectiveOperationException e) {
                throw new IOException("Failed to call waitForPrimaryDevice", e);
            }
            if (result instanceof NetworkResult.Success<?> success) {
                final var response = (TransferArchiveResponse) success.getResult();
                if (response == null) {
                    continue;
                }
                if (response.getHasArchive() || response.getError() != null) {
                    return response;
                }
                logger.debug("Link and sync: no archive yet (attempt {}), polling again", attempts);
            } else if (result instanceof NetworkResult.StatusCodeError<?> statusError) {
                final var code = statusError.getCode();
                if (code == 204 || code == 408 || code == 429) {
                    logger.debug("Link and sync: waiting for primary (HTTP {}), attempt {}", code, attempts);
                    sleepQuietly(2000);
                    continue;
                }
                throw new IOException("Waiting for transfer archive failed with HTTP " + code, statusError.getException());
            } else if (result instanceof NetworkResult.NetworkError<?> networkError) {
                logger.warn("Link and sync: network error while waiting for archive, retrying: {}",
                        networkError.getException().getMessage());
                sleepQuietly(5000);
            } else if (result instanceof NetworkResult.ApplicationError<?> appError) {
                throw new IOException("Waiting for transfer archive failed", appError.getThrowable());
            }
        }
        return null;
    }

    private static void sleepQuietly(final long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Verify the MAC, decrypt + gunzip the archive, write the raw
     * length-delimited frames to {@code out.binproto} and a JSON export to
     * {@code out}.
     */
    public static void decryptAndExport(final File encrypted, final MessageBackupKey key, final File out) throws IOException {
        final long total = encrypted.length();
        if (total < IV_SIZE + MAC_SIZE + 1) {
            throw new IOException("Transfer archive too small: " + total + " bytes");
        }
        long prefix = 0;
        try (var in = new BufferedInputStream(new FileInputStream(encrypted))) {
            final var head = in.readNBytes(FORWARD_SECRECY_MAGIC.length);
            if (MessageDigest.isEqual(head, FORWARD_SECRECY_MAGIC)) {
                // Forward-secrecy metadata prefix (not expected for linking archives) — skip it.
                final int metaLen = readVarInt32(in);
                prefix = FORWARD_SECRECY_MAGIC.length + varIntSize(metaLen) + metaLen;
                logger.info("Link and sync: skipping {} bytes of forward-secrecy metadata", prefix);
            }
        }
        final long encryptedLength = total - prefix;

        // 1. MAC over everything (after the prefix) except the trailing MAC.
        final byte[] macKey = key.getHmacKey();
        final byte[] aesKey = key.getAesKey();
        final Mac mac;
        try {
            mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        } catch (Exception e) {
            throw new IOException("HMAC init failed", e);
        }
        final byte[] expectedMac = new byte[MAC_SIZE];
        try (var in = new BufferedInputStream(new FileInputStream(encrypted))) {
            in.skipNBytes(prefix);
            long remaining = encryptedLength - MAC_SIZE;
            final byte[] buf = new byte[1 << 16];
            while (remaining > 0) {
                final int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                if (n < 0) {
                    throw new EOFException("Archive truncated");
                }
                mac.update(buf, 0, n);
                remaining -= n;
            }
            if (in.readNBytes(expectedMac, 0, MAC_SIZE) != MAC_SIZE) {
                throw new EOFException("Archive missing MAC");
            }
        }
        if (!MessageDigest.isEqual(mac.doFinal(), expectedMac)) {
            throw new IOException("Transfer archive MAC mismatch (wrong ephemeral key or corrupt download)");
        }

        // 2. Decrypt + gunzip, split frames, write raw + JSON.
        final File rawOut = new File(out.getPath() + ".binproto");
        long frames = 0;
        long jsonLines = 0;
        long exportErrors = 0;
        try (var fileIn = new BufferedInputStream(new FileInputStream(encrypted))) {
            fileIn.skipNBytes(prefix);
            final byte[] iv = fileIn.readNBytes(IV_SIZE);
            final Cipher cipher;
            try {
                cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new IvParameterSpec(iv));
            } catch (Exception e) {
                throw new IOException("AES init failed", e);
            }
            final InputStream limited = new LimitedInputStream(fileIn, encryptedLength - IV_SIZE - MAC_SIZE);
            try (var plain = new BufferedInputStream(new GZIPInputStream(new CipherInputStream(limited, cipher)));
                    var raw = new BufferedOutputStream(new FileOutputStream(rawOut));
                    var json = new OutputStreamWriter(new BufferedOutputStream(new FileOutputStream(out)),
                            StandardCharsets.UTF_8)) {
                // BackupInfo header
                final byte[] backupInfo = readDelimited(plain);
                if (backupInfo == null) {
                    throw new IOException("Transfer archive has no BackupInfo header");
                }
                writeDelimited(raw, backupInfo);

                BackupJsonExporter exporter = null;
                try {
                    final var started = BackupJsonExporter.start(backupInfo, false);
                    exporter = started.getFirst();
                    json.write(started.getSecond());
                    json.write('\n');
                } catch (Throwable t) {
                    logger.warn("Link and sync: JSON export unavailable ({}); raw frames are still written to {}",
                            t.toString(),
                            rawOut);
                }

                final var batch = new ByteArrayOutputStream();
                final Map<String, String> groupIds = new LinkedHashMap<>();
                int inBatch = 0;
                byte[] frame;
                while ((frame = readDelimited(plain)) != null) {
                    frames++;
                    writeDelimited(raw, frame);
                    if (exporter != null) {
                        writeDelimited(batch, frame);
                        inBatch++;
                        if (inBatch >= 200) {
                            final var counts = exportBatch(exporter, batch.toByteArray(), json, groupIds);
                            jsonLines += counts[0];
                            exportErrors += counts[1];
                            batch.reset();
                            inBatch = 0;
                        }
                    }
                }
                if (exporter != null) {
                    if (inBatch > 0) {
                        final var counts = exportBatch(exporter, batch.toByteArray(), json, groupIds);
                        jsonLines += counts[0];
                        exportErrors += counts[1];
                    }
                    final var problem = exporter.finishExport();
                    if (problem != null) {
                        logger.warn("Link and sync: backup validation reported: {}", problem);
                    }
                    exporter.close();
                    writeGroupSidecar(out, groupIds);
                }
            }
        }
        logger.info("Link and sync: exported {} frames ({} JSON lines, {} export errors) to {} / {}",
                frames,
                jsonLines,
                exportErrors,
                out,
                rawOut);
    }

    private static long[] exportBatch(
            final BackupJsonExporter exporter,
            final byte[] frames,
            final Writer json,
            final Map<String, String> groupIds
    ) throws IOException {
        long lines = 0;
        long errors = 0;
        final java.util.List<FrameExportResult> results;
        try {
            results = exporter.exportFrames(frames);
        } catch (org.signal.libsignal.messagebackup.ValidationError e) {
            logger.warn("Link and sync: frame batch failed validation, skipping {} bytes: {}", frames.length, e.getMessage());
            return new long[]{0, 1};
        }
        for (final FrameExportResult r : results) {
            if (r.getLine() != null) {
                json.write(r.getLine());
                json.write('\n');
                lines++;
                noteGroupMasterKey(r.getLine(), groupIds);
            }
            if (r.getErrorMessage() != null) {
                errors++;
                if (errors <= 20) {
                    logger.debug("Link and sync: frame export problem: {}", r.getErrorMessage());
                }
            }
        }
        return new long[]{lines, errors};
    }

    /**
     * The backup carries a group's <em>master key</em>, not its id. Derive the
     * group identifier (what signal-cli/Desktop call {@code groupId}) so
     * importers can key group conversations consistently; collected into a
     * sidecar {@code out.groups.json} map of masterKey(b64) → groupId(b64).
     */
    private static void noteGroupMasterKey(final String jsonLine, final Map<String, String> groupIds) {
        if (!jsonLine.contains("\"masterKey\"")) {
            return;
        }
        final var m = MASTER_KEY_JSON.matcher(jsonLine);
        while (m.find()) {
            final var b64 = m.group(1);
            if (groupIds.containsKey(b64)) {
                continue;
            }
            try {
                final var masterKey = new org.signal.libsignal.zkgroup.groups.GroupMasterKey(Base64.getDecoder()
                        .decode(b64));
                final var groupId = org.signal.libsignal.zkgroup.groups.GroupSecretParams.deriveFromMasterKey(masterKey)
                        .getPublicParams()
                        .getGroupIdentifier()
                        .serialize();
                groupIds.put(b64, Base64.getEncoder().encodeToString(groupId));
            } catch (Exception e) {
                logger.debug("Could not derive group id from master key: {}", e.toString());
            }
        }
    }

    private static void writeGroupSidecar(final File out, final Map<String, String> groupIds) throws IOException {
        final var sidecar = new File(out.getPath() + ".groups.json");
        try (var w = new OutputStreamWriter(new FileOutputStream(sidecar), StandardCharsets.UTF_8)) {
            w.write("{\n");
            var first = true;
            for (final var e : groupIds.entrySet()) {
                if (!first) {
                    w.write(",\n");
                }
                first = false;
                w.write("  \"" + e.getKey() + "\": \"" + e.getValue() + "\"");
            }
            w.write("\n}\n");
        }
    }

    // ---- varint framing -----------------------------------------------------

    static byte[] readDelimited(final InputStream in) throws IOException {
        final int first = in.read();
        if (first < 0) {
            return null;
        }
        int length = first & 0x7F;
        int shift = 7;
        int b = first;
        while ((b & 0x80) != 0) {
            b = in.read();
            if (b < 0) {
                throw new EOFException("Truncated varint");
            }
            length |= (b & 0x7F) << shift;
            shift += 7;
            if (shift > 35) {
                throw new IOException("Varint too long");
            }
        }
        if (length < 0 || length > 64 * 1024 * 1024) {
            throw new IOException("Implausible frame length " + length);
        }
        final byte[] data = in.readNBytes(length);
        if (data.length != length) {
            throw new EOFException("Truncated frame");
        }
        return data;
    }

    static int readVarInt32(final InputStream in) throws IOException {
        int result = 0;
        int shift = 0;
        while (true) {
            final int b = in.read();
            if (b < 0) {
                throw new EOFException("Truncated varint");
            }
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
    }

    static int varIntSize(int value) {
        int size = 1;
        while ((value & ~0x7F) != 0) {
            size++;
            value >>>= 7;
        }
        return size;
    }

    static void writeDelimited(final OutputStream out, final byte[] data) throws IOException {
        int value = data.length;
        while ((value & ~0x7F) != 0) {
            out.write((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        out.write(value);
        out.write(data);
    }

    /** Reads at most {@code limit} bytes from the wrapped stream. */
    private static final class LimitedInputStream extends InputStream {

        private final InputStream in;
        private long remaining;

        LimitedInputStream(final InputStream in, final long limit) {
            this.in = in;
            this.remaining = limit;
        }

        @Override
        public int read() throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            final int b = in.read();
            if (b >= 0) {
                remaining--;
            }
            return b;
        }

        @Override
        public int read(final byte[] b, final int off, final int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            final int n = in.read(b, off, (int) Math.min(len, remaining));
            if (n > 0) {
                remaining -= n;
            }
            return n;
        }
    }
}
