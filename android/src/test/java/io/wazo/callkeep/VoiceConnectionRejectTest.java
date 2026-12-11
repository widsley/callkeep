package io.wazo.callkeep;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import android.content.ContextWrapper;
import android.telecom.Call;

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/** COM-733: every reject path from the dialer closes the connection, the same as onReject(). */
public class VoiceConnectionRejectTest {
    private static final String CALL_UUID = "com733-reject-test";
    private VoiceConnection connection;

    @Before
    public void setUp() throws Exception {
        HashMap<String, Object> data = new HashMap<>();
        data.put(CallKeepConstants.EXTRA_CALL_UUID, CALL_UUID);
        connection = new VoiceConnection(new ContextWrapper(null), data);
        currentConnections().put(CALL_UUID, connection);
        assertNotNull(VoiceConnectionService.getConnection(CALL_UUID));
    }

    @After
    public void tearDown() throws Exception {
        currentConnections().remove(CALL_UUID);
    }

    @Test
    public void rejectClosesTheConnection() {
        connection.onReject();

        assertNull(VoiceConnectionService.getConnection(CALL_UUID));
    }

    @Test
    public void rejectWithReasonClosesTheConnection() {
        connection.onReject(Call.REJECT_REASON_DECLINED);

        assertNull(VoiceConnectionService.getConnection(CALL_UUID));
    }

    @Test
    public void rejectWithMessageClosesTheConnection() {
        connection.onReject("Can't talk now");

        assertNull(VoiceConnectionService.getConnection(CALL_UUID));
    }

    /** The service keeps connections in a private map; the test registers its own entry there. */
    @SuppressWarnings("unchecked")
    private static Map<String, VoiceConnection> currentConnections() throws Exception {
        Field field = VoiceConnectionService.class.getDeclaredField("currentConnections");
        field.setAccessible(true);
        return (Map<String, VoiceConnection>) field.get(null);
    }
}
