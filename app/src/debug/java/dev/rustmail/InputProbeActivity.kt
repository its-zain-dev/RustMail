package dev.rustmail

import android.app.Activity
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillManager
import android.widget.EditText
import android.widget.FrameLayout

// Empty, local form used by the instrumentation APK. No account or mail content.
class InputProbeActivity : Activity() {
    lateinit var field: EditText
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        field = EditText(this).apply {
            id = View.generateViewId()
            hint = "Verification code"
            inputType = InputType.TYPE_CLASS_NUMBER
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            setAutofillHints("emailOTPCode")
            filters = arrayOf(InputFilter.LengthFilter(6))
            showSoftInputOnFocus = false
        }
        val root = FrameLayout(this).apply { isFocusableInTouchMode = true }
        root.addView(field, FrameLayout.LayoutParams(-1, 140).apply { topMargin = 220 })
        setContentView(root)
        root.requestFocus()
    }

    fun focusCode() {
        field.requestFocus()
        getSystemService(AutofillManager::class.java).requestAutofill(field)
    }
}
