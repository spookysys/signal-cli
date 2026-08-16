package org.asamk.signal.manager;

import org.asamk.signal.manager.api.UserAlreadyExistsException;

import java.io.IOException;
import java.net.URI;
import java.util.concurrent.TimeoutException;

public interface ProvisioningManager {

    URI getDeviceLinkUri() throws TimeoutException, IOException;

    String finishDeviceLink(String deviceName) throws IOException, TimeoutException, UserAlreadyExistsException;

    /**
     * Enable "link and sync": advertise the transfer-archive capability when
     * linking so the primary device offers to transfer message history, then
     * download, decrypt and export that archive to {@code out} (JSON, plus the
     * raw decrypted frames as {@code out + ".binproto"}) once the link is
     * complete. Must be called before {@link #getDeviceLinkUri()}.
     */
    default void setTransferArchiveOutput(java.io.File out) {
    }
}
