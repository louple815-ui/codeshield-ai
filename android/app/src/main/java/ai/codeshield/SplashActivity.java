package ai.codeshield;

import android.app.Activity;
import android.animation.AnimatorSet;
import android.animation.ValueAnimator;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

public final class SplashActivity extends Activity {
    private static final long INTRO_DURATION_MS = 3900;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable openApp = () -> {
        startActivity(new android.content.Intent(this, MainActivity.class));
        if (Build.VERSION.SDK_INT >= 34) {
            overrideActivityTransition(OVERRIDE_TRANSITION_OPEN, android.R.anim.fade_in, android.R.anim.fade_out);
        } else {
            overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
        }
        finish();
    };
    private AnimatorSet entrance;
    private ValueAnimator eyeAnimation;
    private ValueAnimator energyAnimation;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(Color.BLACK);
        getWindow().setNavigationBarColor(Color.BLACK);
        if (Build.VERSION.SDK_INT >= 29) {
            getWindow().setNavigationBarContrastEnforced(false);
        }
        buildSplash();
        handler.postDelayed(openApp, INTRO_DURATION_MS);
    }

    private void buildSplash() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setGravity(Gravity.CENTER);
        page.setBackgroundColor(Color.BLACK);
        page.setPadding(dp(18), dp(12), dp(18), dp(18));

        FrameLayout portrait = new FrameLayout(this);
        int imageSize = Math.min(dp(390), getResources().getDisplayMetrics().widthPixels - dp(36));
        LinearLayout.LayoutParams portraitParams = new LinearLayout.LayoutParams(imageSize, imageSize);
        portraitParams.gravity = Gravity.CENTER;
        page.addView(portrait, portraitParams);

        ImageView wolf = new ImageView(this);
        wolf.setImageResource(R.drawable.onadja_wolf);
        wolf.setScaleType(ImageView.ScaleType.FIT_CENTER);
        wolf.setAlpha(0f);
        wolf.setScaleX(0.94f);
        wolf.setScaleY(0.94f);
        portrait.addView(wolf, new FrameLayout.LayoutParams(-1, -1));

        WolfEyesView eyes = new WolfEyesView(this);
        portrait.addView(eyes, new FrameLayout.LayoutParams(-1, -1));
        EnergySweepView energy = new EnergySweepView(this);
        energy.setAlpha(0f);
        portrait.addView(energy, new FrameLayout.LayoutParams(-1, -1));

        TextView title = new TextView(this);
        title.setText("CodeShield AI");
        title.setTextColor(Color.WHITE);
        title.setTextSize(25);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        title.setAlpha(0f);
        LinearLayout.LayoutParams titleParams = new LinearLayout.LayoutParams(-1, -2);
        titleParams.topMargin = dp(8);
        page.addView(title, titleParams);

        TextView brand = new TextView(this);
        brand.setText("Onadja production.BF");
        brand.setTextColor(Color.rgb(192, 192, 192));
        brand.setTextSize(14);
        brand.setLetterSpacing(0.08f);
        brand.setGravity(Gravity.CENTER);
        brand.setAlpha(0f);
        page.addView(brand);

        LinearLayout loading = new LinearLayout(this);
        loading.setOrientation(LinearLayout.HORIZONTAL);
        loading.setGravity(Gravity.CENTER);
        loading.setAlpha(0f);
        LinearLayout.LayoutParams loadingParams = new LinearLayout.LayoutParams(-1, -2);
        loadingParams.topMargin = dp(24);
        page.addView(loading, loadingParams);

        ProgressBar spinner = new ProgressBar(this);
        spinner.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(Color.rgb(57, 255, 20)));
        loading.addView(spinner, new LinearLayout.LayoutParams(dp(24), dp(24)));
        TextView status = new TextView(this);
        status.setText("  Préparation de votre espace sécurisé…");
        status.setTextColor(Color.rgb(166, 166, 166));
        status.setTextSize(12);
        loading.addView(status);

        setContentView(page);
        animateEntrance(wolf, eyes, energy, title, brand, loading);
    }

    private void animateEntrance(
            ImageView wolf,
            WolfEyesView eyes,
            EnergySweepView energy,
            TextView title,
            TextView brand,
            View loading
    ) {
        ValueAnimator reveal = ValueAnimator.ofFloat(0f, 1f);
        reveal.setDuration(1250);
        reveal.setInterpolator(new DecelerateInterpolator());
        reveal.addUpdateListener(animation -> {
            float value = (float) animation.getAnimatedValue();
            wolf.setAlpha(value);
            wolf.setScaleX(0.94f + 0.06f * value);
            wolf.setScaleY(0.94f + 0.06f * value);
        });

        eyeAnimation = ValueAnimator.ofFloat(0f, 1f, 0.52f, 1f, 0.72f);
        eyeAnimation.setStartDelay(250);
        eyeAnimation.setDuration(1850);
        eyeAnimation.setInterpolator(new LinearInterpolator());
        eyeAnimation.addUpdateListener(animation -> eyes.setGlow((float) animation.getAnimatedValue()));

        energyAnimation = ValueAnimator.ofFloat(-0.3f, 1.3f);
        energyAnimation.setStartDelay(1550);
        energyAnimation.setDuration(850);
        energyAnimation.setInterpolator(new LinearInterpolator());
        energyAnimation.addUpdateListener(animation -> {
            float value = (float) animation.getAnimatedValue();
            energy.setProgress(value);
            energy.setAlpha(Math.max(0f, 1f - Math.abs(0.5f - value) / 0.8f));
        });

        ValueAnimator revealBrand = ValueAnimator.ofFloat(0f, 1f);
        revealBrand.setStartDelay(1900);
        revealBrand.setDuration(700);
        revealBrand.setInterpolator(new DecelerateInterpolator());
        revealBrand.addUpdateListener(animation -> {
            float alpha = (float) animation.getAnimatedValue();
            title.setAlpha(alpha);
            brand.setAlpha(alpha);
        });

        ValueAnimator revealLoading = ValueAnimator.ofFloat(0f, 1f);
        revealLoading.setStartDelay(2600);
        revealLoading.setDuration(500);
        revealLoading.addUpdateListener(animation -> loading.setAlpha((float) animation.getAnimatedValue()));

        entrance = new AnimatorSet();
        entrance.playTogether(reveal, eyeAnimation, energyAnimation, revealBrand, revealLoading);
        entrance.start();
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        if (entrance != null) entrance.cancel();
        if (eyeAnimation != null) eyeAnimation.cancel();
        if (energyAnimation != null) energyAnimation.cancel();
        super.onDestroy();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private static final class WolfEyesView extends View {
        private final android.graphics.Paint paint = new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
        private final int green = Color.rgb(57, 255, 20);
        private float glow;

        WolfEyesView(Activity activity) {
            super(activity);
            setLayerType(View.LAYER_TYPE_SOFTWARE, null);
            setAlpha(0f);
        }

        void setGlow(float value) {
            glow = value;
            invalidate();
        }

        @Override
        protected void onDraw(android.graphics.Canvas canvas) {
            super.onDraw(canvas);
            if (glow <= 0f) return;
            float radius = Math.min(getWidth(), getHeight()) * 0.11f;
            drawEye(canvas, getWidth() * 0.375f, getHeight() * 0.465f, radius);
            drawEye(canvas, getWidth() * 0.625f, getHeight() * 0.465f, radius);
        }

        private void drawEye(android.graphics.Canvas canvas, float x, float y, float radius) {
            paint.setShader(new android.graphics.RadialGradient(
                    x, y, radius,
                    new int[]{0x9939FF14, 0x5539FF14, 0x0039FF14},
                    new float[]{0f, 0.42f, 1f},
                    android.graphics.Shader.TileMode.CLAMP
            ));
            paint.setAlpha(Math.min(255, Math.round(220f * glow)));
            canvas.drawCircle(x, y, radius, paint);
            paint.setShader(null);
            paint.setColor(green);
            paint.setAlpha(Math.min(255, Math.round(185f * glow)));
            canvas.drawOval(x - radius * 0.36f, y - radius * 0.12f, x + radius * 0.36f, y + radius * 0.12f, paint);
            paint.setAlpha(255);
        }
    }

    private static final class EnergySweepView extends View {
        private final android.graphics.Paint paint = new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
        private float progress;

        EnergySweepView(Activity activity) {
            super(activity);
            setLayerType(View.LAYER_TYPE_SOFTWARE, null);
        }

        void setProgress(float value) {
            progress = value;
            invalidate();
        }

        @Override
        protected void onDraw(android.graphics.Canvas canvas) {
            super.onDraw(canvas);
            float centerX = progress * getWidth();
            float centerY = getHeight() * 0.53f;
            paint.setShader(new android.graphics.LinearGradient(
                    centerX - getWidth() * 0.3f, centerY,
                    centerX + getWidth() * 0.3f, centerY,
                    new int[]{0x0039FF14, 0xCC39FF14, 0xFFFFFFFF, 0xCC39FF14, 0x0039FF14},
                    null,
                    android.graphics.Shader.TileMode.CLAMP
            ));
            paint.setAlpha(225);
            canvas.drawRect(0, centerY - dp(2), getWidth(), centerY + dp(2), paint);
            paint.setShader(null);
        }

        private int dp(int value) {
            return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
        }
    }
}
