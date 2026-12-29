package com.acorigins.port;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.File;

/**
 * Clean Phase 3 bootstrap MainActivity:
 * - Fullscreen landscape SurfaceView -> NativeBridge.nativeSetSurface
 * - "Launch" button enabled when ProfileConfig.supported()
 * - Keyboard + Xbox-layout gamepad KeyEvent/MotionEvent forwarding -> NativeBridge
 * - Focus/pause-safe input clear
 */
public final class MainActivity extends Activity implements SurfaceHolder.Callback {
    private SurfaceView surfaceView;
    private LinearLayout panel;
    private Button launchButton;
    private TextView status;
    private ProfileConfig profile = new ProfileConfig();
    private volatile boolean engineStarted = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        File extDir = getExternalFilesDir(null);
        if (extDir != null) {
            String root = extDir.getAbsolutePath();
            if (!root.endsWith("/")) root = root + "/";
            NativeBridge.nativeSetAssetRoot(root);
        }
        NativeBridge.nativeGetProfileConfig(profile);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        surfaceView = new SurfaceView(this);
        surfaceView.setFocusable(true);
        surfaceView.setFocusableInTouchMode(true);
        surfaceView.setOnTouchListener((v, ev) -> {
            if (!engineStarted) return false;
            int act = ev.getActionMasked();
            if (act == MotionEvent.ACTION_DOWN || act == MotionEvent.ACTION_MOVE ||
                act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) {
                NativeBridge.nativeTouchEvent(act, ev.getX(), ev.getY(), v.getWidth(), v.getHeight());
                return true;
            }
            return false;
        });
        surfaceView.getHolder().addCallback(this);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));

        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setGravity(Gravity.CENTER);
        panel.setPadding(48, 32, 48, 32);
        panel.setBackgroundColor(0xB0101018);

        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setTextSize(16f);
        status.setGravity(Gravity.CENTER);
        status.setText(profile.toString());
        panel.addView(status);

        launchButton = new Button(this);
        launchButton.setText("Launch");
        launchButton.setEnabled(profile.supported());
        launchButton.setOnClickListener(v -> launchEngine());
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = 24;
        panel.addView(launchButton, btnLp);

        FrameLayout.LayoutParams panelLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER);
        root.addView(panel, panelLp);

        setContentView(root);
        hideSystemUi();
    }

    private void hideSystemUi() {
        View decor = getWindow().getDecorView();
        decor.setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_FULLSCREEN
                | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
    }

    private void launchEngine() {
        if (engineStarted || !profile.supported()) return;
        engineStarted = true;
        panel.setVisibility(View.GONE);
        surfaceView.requestFocus();
        NativeBridge.nativeStart();
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        NativeBridge.nativeSetSurface(holder.getSurface());
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        NativeBridge.nativeSetSurface(holder.getSurface());
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        NativeBridge.nativeSetSurface(null);
    }

    @Override
    protected void onPause() {
        super.onPause();
        NativeBridge.nativeClearInput();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            hideSystemUi();
        } else {
            NativeBridge.nativeClearInput();
        }
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        int kc = event.getKeyCode();
        // Always let hardware volume keys behave normally.
        if (kc == KeyEvent.KEYCODE_VOLUME_UP || kc == KeyEvent.KEYCODE_VOLUME_DOWN ||
            kc == KeyEvent.KEYCODE_VOLUME_MUTE) {
            return super.dispatchKeyEvent(event);
        }
        int action = event.getAction();
        if (action == KeyEvent.ACTION_DOWN || action == KeyEvent.ACTION_UP) {
            NativeBridge.nativeKeyEvent(action, kc, event.getRepeatCount(), event.getSource());
            if (engineStarted) {
                return true;
            }
        }
        return super.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchGenericMotionEvent(MotionEvent event) {
        int src = event.getSource();
        boolean isPad = ((src & InputDevice.SOURCE_JOYSTICK) != 0)
                || ((src & InputDevice.SOURCE_GAMEPAD) != 0);
        if (isPad && event.getAction() == MotionEvent.ACTION_MOVE) {
            float lx = event.getAxisValue(MotionEvent.AXIS_X);
            float ly = event.getAxisValue(MotionEvent.AXIS_Y);
            float rx = event.getAxisValue(MotionEvent.AXIS_Z);
            float ry = event.getAxisValue(MotionEvent.AXIS_RZ);
            float lt = Math.max(event.getAxisValue(MotionEvent.AXIS_LTRIGGER),
                                event.getAxisValue(MotionEvent.AXIS_BRAKE));
            float rt = Math.max(event.getAxisValue(MotionEvent.AXIS_RTRIGGER),
                                event.getAxisValue(MotionEvent.AXIS_GAS));
            float hx = event.getAxisValue(MotionEvent.AXIS_HAT_X);
            float hy = event.getAxisValue(MotionEvent.AXIS_HAT_Y);
            NativeBridge.nativeMotionEvent(lx, ly, rx, ry, lt, rt, hx, hy);
            return true;
        }
        return super.dispatchGenericMotionEvent(event);
    }
}
