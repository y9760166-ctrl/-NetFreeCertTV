package il.netfree.certtv;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.security.KeyChain;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MainActivity extends Activity {

    private static final int REQ_SYSTEM = 77;
    private static final String ADB_LINES =
            "adb connect <IP-OF-PROJECTOR>:5555\n"
                    + "adb shell dpm set-device-owner il.netfree.certtv/.AdminReceiver";

    private static class Cert {
        String file;
        String label;
        byte[] der;
        String sha256;
    }

    private final List<Cert> certs = new ArrayList<>();
    private DevicePolicyManager dpm;
    private ComponentName admin;

    private TextView statusView;
    private TextView helpView;
    private TextView adbView;
    private TextView logView;
    private int systemIndex = -1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        dpm = (DevicePolicyManager) getSystemService(Context.DEVICE_POLICY_SERVICE);
        admin = new ComponentName(this, AdminReceiver.class);
        loadCerts();
        buildUi();
        refreshStatus();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (statusView != null) {
            refreshStatus();
        }
    }

    // ---------------------------------------------------------------- certs

    private void loadCerts() {
        try {
            String[] names = getAssets().list("certs");
            if (names == null) {
                return;
            }
            Arrays.sort(names);
            for (String n : names) {
                if (!n.endsWith(".crt")) {
                    continue;
                }
                byte[] raw = readAsset("certs/" + n);
                byte[] der = pemToDer(raw);
                Cert c = new Cert();
                c.file = n;
                c.label = labelFor(n);
                c.der = der;
                c.sha256 = sha256(der);
                certs.add(c);
            }
        } catch (Exception e) {
            // shown later in the log
            pendingError = "שגיאה בטעינת התעודות: " + e;
        }
    }

    private String pendingError = null;

    private static String labelFor(String file) {
        if (file.contains("ed25519")) return "ED25519";
        if (file.contains("prime256v1")) return "ECC256";
        if (file.contains("secp384r1")) return "ECC384";
        if (file.contains("rsa_2037")) return "RSA 2037";
        if (file.contains("rsa")) return "RSA";
        return file;
    }

    private byte[] readAsset(String path) throws Exception {
        InputStream in = getAssets().open(path);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int r;
            while ((r = in.read(buf)) > 0) {
                out.write(buf, 0, r);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    /** Converts PEM text to DER bytes; if the data is not PEM it is returned as is. */
    private static byte[] pemToDer(byte[] raw) {
        String text = new String(raw);
        if (!text.contains("-----BEGIN")) {
            return raw;
        }
        String body = text
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");
        return Base64.decode(body, Base64.DEFAULT);
    }

    private static String sha256(byte[] data) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    private Set<String> installedFingerprints() {
        Set<String> out = new HashSet<>();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidCAStore");
            ks.load(null, null);
            Enumeration<String> en = ks.aliases();
            while (en.hasMoreElements()) {
                String alias = en.nextElement();
                try {
                    Certificate c = ks.getCertificate(alias);
                    if (c != null) {
                        out.add(sha256(c.getEncoded()));
                    }
                } catch (Exception ignored) {
                    // a certificate this Android version cannot parse - skip it
                }
            }
        } catch (Exception e) {
            log("שגיאה בבדיקת מאגר התעודות: " + e);
        }
        return out;
    }

    // ------------------------------------------------------------------- UI

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private TextView text(String s, int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        if (bold) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(6), 0, dp(6));
        t.setLayoutParams(lp);
        return t;
    }

    private Button button(String label, final Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        b.setFocusable(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(6), 0, dp(6));
        b.setLayoutParams(lp);
        b.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                action.run();
            }
        });
        return b;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(40), dp(24), dp(40), dp(24));
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(text("התקנת תעודות נטפרי", 28, true));
        statusView = text("", 18, false);
        root.addView(statusView);

        root.addView(button("התקן את כל התעודות", new Runnable() {
            @Override
            public void run() {
                installAllAsOwner();
            }
        }));

        helpView = text("", 17, false);
        root.addView(helpView);
        adbView = text(ADB_LINES, 16, false);
        adbView.setTypeface(Typeface.MONOSPACE);
        adbView.setTextDirection(View.TEXT_DIRECTION_LTR);
        adbView.setGravity(Gravity.LEFT);
        root.addView(adbView);

        root.addView(button("בדוק מה מותקן", new Runnable() {
            @Override
            public void run() {
                refreshStatus();
                log("הסטטוס עודכן.");
            }
        }));
        root.addView(button("נסה התקנה רגילה דרך המערכת", new Runnable() {
            @Override
            public void run() {
                systemIndex = -1;
                systemInstallNext();
            }
        }));
        root.addView(button("פתח הגדרות אבטחה", new Runnable() {
            @Override
            public void run() {
                openSettings(Settings.ACTION_SECURITY_SETTINGS);
            }
        }));
        root.addView(button("פתח הגדרות מפתחים", new Runnable() {
            @Override
            public void run() {
                openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS);
            }
        }));
        root.addView(button("הסר את התעודות", new Runnable() {
            @Override
            public void run() {
                confirm("להסיר את תעודות נטפרי מהמכשיר?", new Runnable() {
                    @Override
                    public void run() {
                        uninstallAllAsOwner();
                    }
                });
            }
        }));
        root.addView(button("שחרר בעלות על המכשיר", new Runnable() {
            @Override
            public void run() {
                confirm("לשחרר את האפליקציה מניהול המכשיר? התעודות שהותקנו יישארו.",
                        new Runnable() {
                            @Override
                            public void run() {
                                releaseOwnership();
                            }
                        });
            }
        }));

        logView = text(pendingError == null ? "" : pendingError + "\n", 16, false);
        root.addView(logView);

        setContentView(scroll);
    }

    private void confirm(String msg, final Runnable onYes) {
        new AlertDialog.Builder(this)
                .setMessage(msg)
                .setPositiveButton("כן", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        onYes.run();
                    }
                })
                .setNegativeButton("ביטול", null)
                .show();
    }

    private void log(final String s) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (logView != null) {
                    logView.append(s + "\n");
                }
            }
        });
    }

    private boolean isOwner() {
        try {
            return dpm != null && dpm.isDeviceOwnerApp(getPackageName());
        } catch (Exception e) {
            return false;
        }
    }

    private void refreshStatus() {
        boolean owner = isOwner();
        Set<String> installed = installedFingerprints();
        StringBuilder sb = new StringBuilder();
        sb.append("גרסת אנדרואיד: ").append(Build.VERSION.RELEASE)
                .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append("בעלות על המכשיר: ").append(owner ? "פעילה" : "לא פעילה").append("\n\n");
        for (Cert c : certs) {
            sb.append("• ").append(c.label).append(": ")
                    .append(installed.contains(c.sha256) ? "מותקן" : "לא מותקן").append("\n");
        }
        statusView.setText(sb.toString());

        if (owner) {
            helpView.setText("המכשיר מוכן. לחץ על \"התקן את כל התעודות\".");
            adbView.setVisibility(View.GONE);
        } else {
            helpView.setText("כדי שהמערכת תאפשר התקנה בכפייה יש לתת לאפליקציה הרשאת "
                    + "בעלות על המכשיר (פעולה חד-פעמית):\n"
                    + "1. הגדרות > אודות > לחץ 7 פעמים על \"מספר בנייה\".\n"
                    + "2. הפעל ניפוי באגים ב-USB ו/או ב-ADB דרך הרשת.\n"
                    + "3. ממחשב באותה רשת הרץ:\n");
            adbView.setVisibility(View.VISIBLE);
        }
    }

    // ------------------------------------------------------------- actions

    private void runAsync(Runnable r) {
        new Thread(r).start();
    }

    private void installAllAsOwner() {
        if (!isOwner()) {
            log("אין עדיין בעלות על המכשיר - בצע את השלבים שמעל ואז נסה שוב.");
            return;
        }
        runAsync(new Runnable() {
            @Override
            public void run() {
                int ok = 0;
                for (Cert c : certs) {
                    try {
                        boolean r = dpm.installCaCert(admin, c.der);
                        log(c.label + ": " + (r ? "הותקן" : "נדחה על ידי המערכת"));
                        if (r) {
                            ok++;
                        }
                    } catch (Exception e) {
                        log(c.label + ": שגיאה - " + e);
                    }
                }
                log("הסתיים. הותקנו " + ok + " מתוך " + certs.size() + ".");
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        refreshStatus();
                    }
                });
            }
        });
    }

    private void uninstallAllAsOwner() {
        if (!isOwner()) {
            log("ההסרה דורשת בעלות על המכשיר.");
            return;
        }
        runAsync(new Runnable() {
            @Override
            public void run() {
                for (Cert c : certs) {
                    try {
                        dpm.uninstallCaCert(admin, c.der);
                        log(c.label + ": הוסר");
                    } catch (Exception e) {
                        log(c.label + ": שגיאה - " + e);
                    }
                }
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        refreshStatus();
                    }
                });
            }
        });
    }

    @SuppressWarnings("deprecation")
    private void releaseOwnership() {
        if (!isOwner()) {
            log("האפליקציה אינה בעלת המכשיר.");
            return;
        }
        try {
            dpm.clearDeviceOwnerApp(getPackageName());
            log("הבעלות שוחררה.");
        } catch (Exception e) {
            log("שגיאה בשחרור הבעלות: " + e);
        }
        refreshStatus();
    }

    private void openSettings(String action) {
        try {
            startActivity(new Intent(action));
        } catch (Exception e) {
            log("מסך ההגדרות הזה לא קיים במכשיר.");
        }
    }

    /** Standard system install, one certificate at a time (works only on some Android versions). */
    private void systemInstallNext() {
        systemIndex++;
        if (systemIndex >= certs.size()) {
            systemIndex = -1;
            log("סיום ניסיון ההתקנה הרגילה.");
            refreshStatus();
            return;
        }
        Cert c = certs.get(systemIndex);
        try {
            Intent i = KeyChain.createInstallIntent();
            i.putExtra(KeyChain.EXTRA_CERTIFICATE, c.der);
            i.putExtra(KeyChain.EXTRA_NAME, "NetFree " + c.label);
            startActivityForResult(i, REQ_SYSTEM);
        } catch (ActivityNotFoundException e) {
            log("במכשיר אין מסך התקנת תעודות של המערכת.");
            systemIndex = -1;
        } catch (Exception e) {
            log("שגיאה: " + e);
            systemIndex = -1;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_SYSTEM || systemIndex < 0) {
            return;
        }
        Cert c = certs.get(systemIndex);
        if (resultCode == RESULT_OK) {
            log(c.label + ": אושר");
            systemInstallNext();
        } else {
            log(c.label + ": לא הותקן. ההתקנה הרגילה לא נתמכת במכשיר הזה - "
                    + "השתמש בשיטת הבעלות על המכשיר.");
            systemIndex = -1;
            refreshStatus();
        }
    }
}
