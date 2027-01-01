package dev.toloo.app;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.util.Log;

import androidx.core.content.FileProvider;

import java.io.File;

/** Opens a checksum-verified downloaded APK in the Android package installer. */
public final class UpdateInstaller {
    private static final String TAG = "TolooUpdateInstaller";

    private UpdateInstaller() {}

    public static String install(Context context, String path) {
        try {
            File file = new File(path);
            if (!file.isFile()) {
                return "the downloaded update file is missing";
            }
            Uri uri = FileProvider.getUriForFile(
                context, context.getPackageName() + ".fileprovider", file);
            Intent intent = new Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return "";
        } catch (Throwable error) {
            Log.e(TAG, "could not open package installer", error);
            return error.getMessage() == null ? error.toString() : error.getMessage();
        }
    }
}
