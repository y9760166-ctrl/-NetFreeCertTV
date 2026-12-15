# NetFree Cert TV

אפליקציה למקרן/טלוויזיה אנדרואיד (ללא רוט) שמתקינה את תעודות נטפרי ב"בעלות על המכשיר" (Device Owner).
זו הדרך היחידה שאנדרואיד מאפשר התקנת תעודת CA בלי מסך ההתקנה הרגיל ובלי רוט.

## בנייה
1. העלה את כל התיקייה ל-GitHub (כולל .github).
2. Actions > Build APK > Run workflow.
3. הורד את NetFreeCertTV-apk (app-debug.apk).

## התקנה על המקרן
1. התקן את ה-APK (USB או ADB):  adb install app-debug.apk
2. הפעל אפשרויות מפתח (אודות > מספר בנייה 7 פעמים) והפעל ניפוי באגים.
3. ממחשב:
   adb connect <IP של המקרן>:5555
   adb shell dpm set-device-owner il.netfree.certtv/.AdminReceiver
4. פתח את האפליקציה ולחץ "התקן את כל התעודות".
5. אחרי שהסתיים אפשר ללחוץ "שחרר בעלות על המכשיר" (התעודות נשארות).

אם הפקודה נכשלת עם "already some accounts on the device": הסר זמנית חשבונות (הגדרות > חשבונות), הרץ שוב, והוסף חזרה.
אם נכשלת עם "already provisioned" או "several users": יש מצב מכשיר שדורש איפוס יצרן לפני ההגדרה.
