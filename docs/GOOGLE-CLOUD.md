# Google Cloud وFirebase

## تسجيل الدخول وتفويض Gmail

يختار المستخدم «المتابعة باستخدام Google» ويمنح صلاحية Gmail في واجهة Google. لتحديد حساب مختلف يختار «اختيار حساب آخر». عند إضافة حساب ثانٍ من الإعدادات يظهر اختيار الحساب صراحة.

ينفّذ المطوّر الخطوات التالية مرة واحدة لكل مشروع وشهادة توقيع. يكفي لتسجيل الدخول مشروع Google Cloud واحد وعميل OAuth من نوع Android. لا تحتاج إلى Firebase أو معرّف عميل Web لفتح صندوق الوارد.

1. فعّل [Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com) في المشروع.
2. في Google Auth Platform أكمل [Branding](https://console.cloud.google.com/auth/branding) واضبط [Audience](https://console.cloud.google.com/auth/audience). لمشروع External في وضع Testing، أضف الحساب الذي ستختاره على الهاتف إلى Test users.
3. في [Data Access](https://console.cloud.google.com/auth/scopes) أضف النطاق `https://www.googleapis.com/auth/gmail.modify`. يستخدمه التطبيق للقراءة والإرسال وتعديل صندوق البريد. اعتمد نوع تطبيق Email client في وثائق المراجعة.
4. من [Clients](https://console.cloud.google.com/auth/clients) أنشئ عميل Android بالحزمة `dev.rustmail` وبصمة SHA-1 لشهادة **النسخة المثبتة**. لا يتطلب تسجيل عميل Android وضع سرّ في APK.
5. أعد محاولة الدخول ووافق على صلاحية Gmail. يقرأ التطبيق عنوان البريد من ملف Gmail الشخصي بواسطة رمز التفويض، ويتحقق من مطابقته للحساب عند تحديده مسبقًا.

### إذا لم يكتمل تسجيل الدخول

- في أخطاء الإعداد افتح «التفاصيل التقنية» لقراءة الحزمة وبصمة SHA-1. رمز Google رقم 8 يعني خطأ داخليًا عامًا وقد يظهر لأسباب متعددة. طابق القيمتين مع عميل Android، خصوصًا عند رمز Google رقم 10. يمكن قراءة البصمة أيضًا بالأمر `apksigner verify --print-certs RustMail.apk`.
- إذا كان الدخول يعمل قبل تحديث APK ثم توقّف، قارن أولًا بصمة النسخة المثبتة ببصمة عميل Android في مشروعك الحالي. إذا تغيّرت الشهادة وأردت الاحتفاظ بالتثبيت الحالي، أنشئ عميل Android إضافيًا في المشروع نفسه للحزمة نفسها والبصمة الجديدة. لا تحذف العميل القديم أو تمسح بيانات التطبيق.
- بصمة [نسخة التثبيت التجريبية 0.2.0](https://github.com/its-zain-dev/RustMail/releases/tag/v0.2.0-beta.1) هي `23:D1:0C:65:95:B9:3D:95:48:E4:AF:6E:7D:7F:56:D2:D1:73:9C:84`. للتأكد محليًا، نفّذ `scripts/verify-android-signer.sh RustMail-0.2.0.apk` بعد ضبط `ANDROID_HOME`. يمكن تمرير البصمة المتوقعة كوسيط ثانٍ للتحقق منها.
- يعرض ملخّص GitHub Actions البصمة، ويفصل ملفات الاختبار المؤقتة في `rustmail-ci-tests-only-temporary-signature`. قد يولّد GitHub Actions مفتاح تصحيح مختلفًا في كل بناء. إذا ضُبطت أسرار التوقيع الموضّحة في README، استخدم ملف `app-release.apk` الموقّع بالمفتاح نفسه في كل بناء للتجربة المباشرة. لنسخة تطوير محلية نفّذ `./gradlew :app:signingReport`. أضف عميلًا منفصلًا لبصمة **Play App Signing** قبل اختبار نسخة المتجر.
- عند رفض الوصول من Google راجع قائمة مستخدمي الاختبار وسياسات المؤسسة. عند ظهور 403 من Gmail راجع تفعيل الواجهة والصلاحيات وحدود الاستخدام. لا تشارك رموز الوصول أو البريد الشخصي عند إرسال تقرير خطأ.

## FCM وPub/Sub

**قبل البدء** يطلب دليل Google تفعيل الفوترة لاستخدام Pub/Sub. راجع [ما يعمل بدون فوترة وطريقة إنتاج ملف للاستيراد في APK](PUSH-AR.md). لا تنفّذ أوامر إعداد الخدمات التالية إذا كان المشروع غير مؤهل. لتشغيلها في مشروع مؤهل حدد المشروع في gcloud واضبط المتغيرين ثم استبدل عنوان المثال بعنوان خادمك.

```sh
export PROJECT_ID="your-project-id"
gcloud config set project "$PROJECT_ID"
export PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
```

للإشعارات الفورية فعّل Pub/Sub API وFirebase Cloud Messaging API. أضف Firebase إلى **المشروع نفسه** الذي يملك موضوع Watch. أنشئ عميل OAuth من نوع Web للحصول على Google ID token الذي يثبت هوية مالك الحساب عند تسجيل جهازه لدى خدمة الترحيل. استخدم **معرّف** العميل في التطبيق والخادم. يحتفظ Google Play Services بصلاحية Gmail الخاصة بالجهاز ولا يتلقى الترحيل رمز Gmail.

في Firebase، سجّل تطبيق Android للحزمة نفسها وأضف بصمات التوقيع اللازمة. اقرأ القيم العامة الأربعة من صفحة إعدادات تطبيق Firebase أو من `google-services.json`. يهيئ التطبيق Firebase برمجيًا من تلك القيم. ضع القيم التالية في `gradle.properties` الخاص بالمستخدم، أو في متغيرات البناء وGitHub Repository Variables.

```properties
FIREBASE_APP_ID=1:NUMBER:android:APP_ID
FIREBASE_API_KEY=ANDROID_API_KEY
FIREBASE_PROJECT_ID=PROJECT_ID
FIREBASE_SENDER_ID=NUMBER
GOOGLE_WEB_CLIENT_ID=WEB_OAUTH_ID.apps.googleusercontent.com
WATCH_TOPIC=projects/PROJECT_ID/topics/rustmail-watch
RELAY_URL=https://relay.example.org
```

أنشئ موضوع Pub/Sub وامنح Gmail حق النشر عليه. استخدم حساب خدمة مخصصًا لتوقيع طلبات Pub/Sub، بحساب تشغيل منفصل يملك إذن إرسال FCM.

```sh
gcloud services enable gmail.googleapis.com pubsub.googleapis.com fcm.googleapis.com
gcloud pubsub topics create rustmail-watch
gcloud pubsub topics add-iam-policy-binding rustmail-watch \
  --member=serviceAccount:gmail-api-push@system.gserviceaccount.com \
  --role=roles/pubsub.publisher
gcloud iam service-accounts create rustmail-push
gcloud iam service-accounts create rustmail-relay
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:rustmail-relay@$PROJECT_ID.iam.gserviceaccount.com" \
  --role=roles/firebasecloudmessaging.admin
gcloud iam service-accounts add-iam-policy-binding "rustmail-push@$PROJECT_ID.iam.gserviceaccount.com" \
  --member="serviceAccount:service-$PROJECT_NUMBER@gcp-sa-pubsub.iam.gserviceaccount.com" \
  --role=roles/iam.serviceAccountTokenCreator
gcloud pubsub subscriptions create rustmail-delivery \
  --topic=rustmail-watch \
  --push-endpoint="https://relay.example.org/push" \
  --push-auth-service-account="rustmail-push@$PROJECT_ID.iam.gserviceaccount.com" \
  --push-auth-token-audience="https://relay.example.org/push" \
  --min-retry-delay=10s --max-retry-delay=300s
```

يتطلب إنشاء الاشتراك أيضًا إذن `iam.serviceAccounts.actAs` على حساب الدفع. تحقق من إنشائه ومنح Pub/Sub service agent الأذونات الموضحة في وثائق اشتراكات الدفع. يتأكد الترحيل من توقيع Google واسم الخدمة و`aud` واسم الاشتراك قبل قبول الحدث.

## تشغيل الترحيل

شغّل خدمة Rust على Google Compute Engine مع حساب التشغيل `rustmail-relay` ونطاق VM ‏`cloud-platform` وقرص دائم مخصص لملف SQLite. اربط شهادة HTTPS لمضيف الترحيل باستخدام وكيل عكسي مثل Caddy. مرّر مسارات الخدمة إلى `127.0.0.1:3001` واسمح بمنفذ HTTPS من الشبكة. شغّل الخدمة بهوية نظام منفصلة وامنع تسجيل أجسام HTTP وترويسات التفويض. يتطلب تشغيل أكثر من نسخة مخزنًا مشتركًا وتصميم ترحيل موزع.

```sh
cargo build --release --locked -p rustmail-relay
```

احفظ المتغيرات التالية في ملف إعدادات مقروء فقط بواسطة مشغل الخدمة، ثم اضبطها في وحدة systemd. ولّد `RELAY_EMAIL_KEY` باستخدام `openssl rand -hex 32`. خزّن المفتاح في مخزن أسرار مناسب. تغييره يتطلب إعادة تسجيل الأجهزة.

```dotenv
RELAY_BIND=127.0.0.1:3001
RELAY_DB=/var/lib/rustmail/relay.sqlite
RELAY_EMAIL_KEY=REPLACE_WITH_RANDOM_HEX
GOOGLE_WEB_CLIENT_ID=WEB_OAUTH_ID.apps.googleusercontent.com
PUSH_AUDIENCE=https://relay.example.org/push
PUSH_SERVICE_ACCOUNT=rustmail-push@PROJECT_ID.iam.gserviceaccount.com
PUSH_SUBSCRIPTION=projects/PROJECT_ID/subscriptions/rustmail-delivery
FIREBASE_PROJECT_ID=PROJECT_ID
```

إذا وضعت الملف التنفيذي في `/usr/local/bin/rustmail-relay`، استخدم وحدة `/etc/systemd/system/rustmail.service` بعد إنشاء مستخدم نظام باسم `rustmail` ووضع المتغيرات السابقة في `/etc/rustmail/relay.env`.

```ini
[Unit]
Description=RustMail notification relay
After=network-online.target

[Service]
User=rustmail
Group=rustmail
EnvironmentFile=/etc/rustmail/relay.env
StateDirectory=rustmail
StateDirectoryMode=0700
UMask=0077
ExecStart=/usr/local/bin/rustmail-relay
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

اضبط Caddy على المضيف نفسه وأشر بسجل DNS إلى عنوان VM. يشغّل `systemctl enable --now rustmail` الترحيل عند الإقلاع.

```caddyfile
relay.example.org {
    reverse_proxy 127.0.0.1:3001
}
```

يجب أن يعيد `GET /health` حالة 204. اختر «تفعيل الإشعارات الفورية» لكل حساب وأكّد نفس حساب Google. يجدد WorkManager الاشتراك قبل انتهاء الصلاحية بيوم، متى سمحت الشبكة والنظام. إذا انتهت عضوية جهاز في الترحيل بعد 90 يومًا من عدم التجديد، أعد تفعيل الإشعارات من الإعدادات. يقتصر Watch على تغييرات INBOX. يستخدم الترحيل الأولوية المرتفعة للأجهزة التي تسمح بإشعارات الحساب والأولوية العادية للحسابات الصامتة. يمكن أن يؤخّر Android التسليم. عند انقطاع الاتصال أو فقدان الإشارة، يستأنف العميل من مؤشر History المحلي.

## قبل النشر

- تحقّق من نطاق `gmail.modify` المقيّد ومن متطلبات OAuth للنشر الخارجي. أكمل التحقق من العلامة التجارية والنطاق وسياسة الخصوصية وقدّم فيديو يبرر استخدام Gmail لكل صلاحية. Google يحدد مدى الحاجة إلى تقييم أمني، ويتضمن ذلك مرور حدث Watch الوصفي وترحيله خارج الجهاز رغم عدم إرسال الرسائل أو OTP.
- راجع [Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy) و[متطلبات نطاقات Gmail](https://developers.google.com/workspace/gmail/api/auth/scopes). عبّئ Data safety بناءً على النشر الفعلي، بما فيه معرف Google ومعرف FCM وبيانات التوجيه والاحتفاظ في الترحيل.
- اختر حزمة الإنتاج قبل تسجيل التطبيق. اضبط Play App Signing، وارفع AAB موقّعًا بمفتاح الرفع عبر مسار اختبار داخلي. يستهدف البناء Android 16 ‏(API 36) وفق متطلب التطبيقات الجديدة. راجع الجدول قبل النشر. [متطلبات مستوى API في Google Play](https://support.google.com/googleplay/android-developer/answer/11926878)
- جرّب إزالة الحساب على جهاز اختباري وتأكد من إلغاء تسجيل الجهاز والـOAuth وحذف البيانات المحلية فعليًا. يتطلب إلغاء الربط اتصالًا، وقد تؤثر إعادة تفويض Gmail على أجهزة أخرى تستخدم عميل Google نفسه. وثّق آلية حذف التسجيلات وانتهاء صلاحيتها وسياسة النسخ الاحتياطي للخادم.
