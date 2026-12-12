package com.keyguard.autofill

import android.content.Context
import android.content.IntentSender
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.keyguard.data.AutofillMatchingPolicy
import com.keyguard.data.VaultEntry
import java.nio.CharBuffer

object AutofillResponseFactory {
  private const val MAX_DATASETS = 20

  fun buildFillResponse(
    context: Context,
    parsed: ParsedAutofillRequest,
    entries: List<VaultEntry>,
  ): FillResponse? {
    if (!parsed.hasFillableFields) return null

    val responseBuilder = FillResponse.Builder()
    var addedDatasets = 0

    for (entry in entries.take(MAX_DATASETS)) {
      val dataset = buildDataset(context, parsed, entry)
      if (dataset != null) {
        responseBuilder.addDataset(dataset)
        addedDatasets++
      }
    }

    attachSaveInfo(responseBuilder, parsed)
    return if (addedDatasets > 0 || parsed.passwordId != null) {
      responseBuilder.build()
    } else {
      null
    }
  }

  fun buildLockedResponse(
    context: Context,
    parsed: ParsedAutofillRequest,
    authIntentSender: IntentSender,
  ): FillResponse? {
    val ids = parsed.allAutofillIds
    if (ids.isEmpty()) return null

    val remoteViews =
      buildRemoteViews(
        context = context,
        title = "Unlock NullVault",
        subtitle = "Tap to unlock credentials for ${parsed.displayTarget}",
      )

    val builder = FillResponse.Builder()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val presentations = Presentations.Builder().setMenuPresentation(remoteViews).build()
      builder.setAuthentication(ids, authIntentSender, presentations)
    } else {
      @Suppress("DEPRECATION")
      builder.setAuthentication(ids, authIntentSender, remoteViews)
    }

    attachSaveInfo(builder, parsed)
    return builder.build()
  }

  fun buildDataset(
    context: Context,
    parsed: ParsedAutofillRequest,
    entry: VaultEntry,
  ): Dataset? {
    val trustedReqDomain =
      AutofillMatchingPolicy.trustedWebDomain(
        packageName = parsed.packageName,
        webDomain = parsed.webDomain,
        browserTrustOverride = { pkg ->
          AutofillMatchingPolicy.isVerifiedBrowserOnDevice(context, pkg)
        },
      )
    val isSubdomain =
      trustedReqDomain != null &&
        AutofillMatchingPolicy.isSubdomainMatch(entry.packageOrDomain, trustedReqDomain)
    val baseSubtitle = entry.username.ifBlank { entry.packageOrDomain }
    val subtitle =
      if (isSubdomain) {
        val rootDomain = AutofillMatchingPolicy.normalizeDomain(entry.packageOrDomain) ?: entry.packageOrDomain
        "$baseSubtitle • Subdomain of $rootDomain"
      } else {
        baseSubtitle
      }

    val remoteViews =
      buildRemoteViews(
        context = context,
        title = entry.title.ifBlank { entry.packageOrDomain },
        subtitle = subtitle,
      )
    val builder =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val presentations = Presentations.Builder().setMenuPresentation(remoteViews).build()
        Dataset.Builder(presentations)
      } else {
        @Suppress("DEPRECATION")
        Dataset.Builder(remoteViews)
      }
    var hasValue = false

    parsed.usernameId?.let { id ->
      if (entry.username.isNotBlank()) {
        val value = AutofillValue.forText(entry.username)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
          builder.setField(id, Field.Builder().setValue(value).build())
        } else {
          @Suppress("DEPRECATION")
          builder.setValue(id, value)
        }
        hasValue = true
      }
    }
    parsed.passwordId?.let { id ->
      if (entry.passwordLength() > 0) {
        entry.usePasswordChars { pwChars ->
          val value = AutofillValue.forText(CharBuffer.wrap(pwChars))
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            builder.setField(id, Field.Builder().setValue(value).build())
          } else {
            @Suppress("DEPRECATION")
            builder.setValue(id, value)
          }
        }
        hasValue = true
      }
    }

    return if (hasValue) builder.build() else null
  }

  private fun attachSaveInfo(
    builder: FillResponse.Builder,
    parsed: ParsedAutofillRequest,
  ) {
    val passwordId = parsed.passwordId ?: return
    val usernameId = parsed.usernameId
    val saveType =
      if (usernameId != null) {
        SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
      } else {
        SaveInfo.SAVE_DATA_TYPE_PASSWORD
      }
    val requiredIds =
      if (usernameId != null) arrayOf(usernameId, passwordId) else arrayOf(passwordId)
    builder.setSaveInfo(SaveInfo.Builder(saveType, requiredIds).build())
  }

  private fun buildRemoteViews(
    context: Context,
    title: String,
    subtitle: String,
  ): RemoteViews {
    return RemoteViews(context.packageName, R.layout.autofill_dataset_item).apply {
      setTextViewText(R.id.autofill_title, title)
      setTextViewText(R.id.autofill_subtitle, subtitle)
    }
  }
}
