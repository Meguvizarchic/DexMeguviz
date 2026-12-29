// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz.art;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.UiAutomation;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.view.WindowManager;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Runs the main method of one host JNI test on ART; each run is a new process. */
public final class SuiteRunner extends Instrumentation {
    private static final CountDownLatch RESUMED = new CountDownLatch(1);
    private Bundle arguments;

    /** Keeps the process in the foreground: some systems freeze a process without a visible window. */
    public static final class Screen extends Activity {
        @Override public void onCreate(Bundle state) {
            super.onCreate(state);
            setShowWhenLocked(true);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }

        @Override public void onResume() {
            super.onResume();
            RESUMED.countDown();
        }
    }

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        this.arguments = arguments;
        start();
    }

    @Override public void onStart() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true);
        System.setOut(out);
        System.setErr(out);
        String libraries = new File(getTargetContext().getApplicationInfo().nativeLibraryDir).getName();
        boolean passed = false;
        try {
            show();
            String list = arguments.getString("fixtures", "");
            String[] args = list.isEmpty() ? new String[0] : list.split(":");
            for (int i = 0; i < args.length; i++) args[i] = fixture(args[i]);
            Method main = Class.forName(arguments.getString("test")).getMethod("main", String[].class);
            main.setAccessible(true);
            main.invoke(null, (Object) args);
            passed = true;
        } catch (Throwable error) {
            error.printStackTrace(out);
        }
        String text = bytes.toString();
        Bundle result = new Bundle();
        result.putString("libraries", libraries);
        result.putString("api", String.valueOf(Build.VERSION.SDK_INT));
        result.putString("stream", "\n" + text.substring(Math.max(0, text.length() - 20000)));
        finish(passed ? Activity.RESULT_OK : Activity.RESULT_CANCELED, result);
    }

    private void show() throws Exception {
        // Started by the shell, which may open a window from the background.
        UiAutomation shell = getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
        String command = "am start -n " + getTargetContext().getPackageName() + "/" + Screen.class.getName();
        try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(shell.executeShellCommand(command))) {
            while (in.read() != -1) { }
        }
        if (!RESUMED.await(30, TimeUnit.SECONDS)) throw new IllegalStateException("the test window did not reach the foreground");
    }

    private String fixture(String name) throws Exception {
        File file = new File(getTargetContext().getFilesDir(), name);
        Files.createDirectories(file.getParentFile().toPath());
        try (InputStream in = getTargetContext().getAssets().open(name)) {
            Files.copy(in, file.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        return file.getPath();
    }
}
