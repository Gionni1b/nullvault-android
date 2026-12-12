package com.keyguard.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

data class ParsedAutofillRequest(
  val packageName: String?,
  val webDomain: String?,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val usernameValue: String?,
  val passwordValue: String?,
) {
  val hasFillableFields: Boolean
    get() = usernameId != null || passwordId != null

  val allAutofillIds: Array<AutofillId>
    get() = listOfNotNull(usernameId, passwordId).toTypedArray()

  val displayTarget: String
    get() = webDomain?.takeIf { it.isNotBlank() }
      ?: packageName?.takeIf { it.isNotBlank() }
      ?: "Unknown app"
}

object AssistStructureParser {

  fun parse(structure: AssistStructure): ParsedAutofillRequest {
    var packageName: String? = structure.activityComponent?.packageName
    var webDomain: String? = null
    var usernameId: AutofillId? = null
    var passwordId: AutofillId? = null
    var usernameValue: String? = null
    var passwordValue: String? = null

    fun visitNode(node: AssistStructure.ViewNode) {
      if (webDomain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
        webDomain = node.webDomain
      }
      if (packageName.isNullOrBlank() && !node.idPackage.isNullOrBlank()) {
        packageName = node.idPackage
      }

      val autofillId = node.autofillId
      if (autofillId != null && node.autofillType != View.AUTOFILL_TYPE_NONE) {
        val textValue = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        val classification = classifyNode(node)
        when (classification) {
          FieldKind.PASSWORD -> {
            if (passwordId == null || !textValue.isNullOrEmpty()) {
              passwordId = autofillId
              if (!textValue.isNullOrEmpty()) passwordValue = textValue
            }
          }
          FieldKind.USERNAME -> {
            if (usernameId == null || !textValue.isNullOrEmpty()) {
              usernameId = autofillId
              if (!textValue.isNullOrEmpty()) usernameValue = textValue
            }
          }
          FieldKind.OTHER -> Unit
        }
      }

      for (i in 0 until node.childCount) {
        visitNode(node.getChildAt(i))
      }
    }

    for (i in 0 until structure.windowNodeCount) {
      visitNode(structure.getWindowNodeAt(i).rootViewNode)
    }

    return ParsedAutofillRequest(
      packageName = packageName,
      webDomain = webDomain,
      usernameId = usernameId,
      passwordId = passwordId,
      usernameValue = usernameValue,
      passwordValue = passwordValue,
    )
  }

  fun parseMultiple(structures: List<AssistStructure>): ParsedAutofillRequest {
    var merged =
      ParsedAutofillRequest(
        packageName = null,
        webDomain = null,
        usernameId = null,
        passwordId = null,
        usernameValue = null,
        passwordValue = null,
      )
    for (structure in structures) {
      val parsed = parse(structure)
      merged =
        ParsedAutofillRequest(
          packageName = parsed.packageName ?: merged.packageName,
          webDomain = parsed.webDomain ?: merged.webDomain,
          usernameId = parsed.usernameId ?: merged.usernameId,
          passwordId = parsed.passwordId ?: merged.passwordId,
          usernameValue = parsed.usernameValue ?: merged.usernameValue,
          passwordValue = parsed.passwordValue ?: merged.passwordValue,
        )
    }
    return merged
  }

  private enum class FieldKind {
    USERNAME,
    PASSWORD,
    OTHER,
  }

  private fun classifyNode(node: AssistStructure.ViewNode): FieldKind {
    val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
    if (
      hints.any {
        it.contains(View.AUTOFILL_HINT_PASSWORD.lowercase()) ||
          it.contains("newpassword") ||
          it.contains("password")
      }
    ) {
      return FieldKind.PASSWORD
    }
    if (
      hints.any {
        it.contains(View.AUTOFILL_HINT_USERNAME.lowercase()) ||
          it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase()) ||
          it.contains("username") ||
          it.contains("email")
      }
    ) {
      return FieldKind.USERNAME
    }

    val inputType = node.inputType
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    val inputClass = inputType and InputType.TYPE_MASK_CLASS
    if (inputClass == InputType.TYPE_CLASS_TEXT) {
      when (variation) {
        InputType.TYPE_TEXT_VARIATION_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD -> return FieldKind.PASSWORD
        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
        InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return FieldKind.USERNAME
      }
    } else if (
      inputClass == InputType.TYPE_CLASS_NUMBER &&
        variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
    ) {
      return FieldKind.PASSWORD
    }

    val descriptors =
      listOfNotNull(
        node.idEntry?.lowercase(),
        node.hint?.lowercase(),
        node.contentDescription?.toString()?.lowercase(),
      )
    if (descriptors.any { it.contains("password") || it.contains("passcode") || it.contains("pwd") }) {
      return FieldKind.PASSWORD
    }
    if (
      descriptors.any {
        it.contains("username") ||
          it.contains("email") ||
          it.contains("login") ||
          it.contains("user_id") ||
          it.contains("account")
      }
    ) {
      return FieldKind.USERNAME
    }

    return FieldKind.OTHER
  }
}
