using System.ComponentModel;
using System.Text;

using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Adapters.Apps;

public sealed class GitAdapter(
	IProcessRunner processRunner,
	OsTrustInheritanceChecker osTrustChecker,
	IRuntimeExecutableLocator executableLocator,
	string? platformOverride = null,
	Func<string, string?>? envVarReader = null) : ITargetAdapter {
	public const string AdapterId = "app-git";
	private const string ArchiveSslBackendKey = "git:http.sslBackend";
	private const string ArchiveOwnedMarkerKey = "git:owned-schannel";
	private const string ExpectedBackend = "schannel";

	private readonly string _platform = platformOverride ?? PathLayout.GetCurrentPlatformKey();
	private readonly Func<string, string?> _readEnv = envVarReader ?? Environment.GetEnvironmentVariable;

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.App;
	public string DisplayName => IsWindows ? "Git for Windows (http.sslBackend=schannel)" : "Git (OS TLS Trust Store)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => IsWindows ? TargetScope.All : TargetScope.System;
	public TargetMode Mode => IsWindows ? TargetMode.Mutating : TargetMode.VerifyOnly;
	public TrustStoreModel TrustStoreModel => IsWindows ? TrustStoreModel.ExplicitDistrust : TrustStoreModel.PositiveTrustOnly;

	private bool IsWindows => string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase);

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		var gitExe = executableLocator.FindExecutable("git");
		if (gitExe is null) {
			return [];
		}

		if (!IsWindows) {
			if (effectiveScope == TargetScope.User) {
				return [];
			}

			return [new TargetInstance(Id, "git-os-inherited", DisplayName, TargetScope.System, gitExe)];
		}

		if (effectiveScope == TargetScope.User) {
			return [new TargetInstance(Id, "git-windows-user", DisplayName, TargetScope.User, gitExe)];
		}

		if (effectiveScope == TargetScope.System) {
			return [new TargetInstance(Id, "git-windows-system", DisplayName, TargetScope.System, gitExe)];
		}

		// TargetScope.All: if --global overrides http.sslBackend, schedule User scope BEFORE System scope so
		// effective config verification on System scope succeeds immediately after --global is remediated.
		var instances = new List<TargetInstance>(2);
		var globalBackend = TryReadScopedGitConfig(gitExe, TargetScope.User, out _);
		if (!string.IsNullOrWhiteSpace(globalBackend)
			&& !string.Equals(globalBackend, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
			instances.Add(new TargetInstance(Id, "git-windows-user", "Git for Windows (--global override)", TargetScope.User, gitExe));
		}

		instances.Add(new TargetInstance(Id, "git-windows-system", DisplayName, TargetScope.System, gitExe));
		return instances;
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		if (!IsWindows) {
			var osCov = osTrustChecker.EvaluateTlsCoverage(tlsDesired);
			var coveredSet = new HashSet<string>(osCov.CoveredSha256, StringComparer.OrdinalIgnoreCase);
			var unsupportedSet = new HashSet<string>(osCov.UnsupportedSha256, StringComparer.OrdinalIgnoreCase);
			var applicable = tlsDesired.Where(e => !unsupportedSet.Contains(e.Metadata.Sha256)).ToList();
			var unsupported = tlsDesired.Where(e => unsupportedSet.Contains(e.Metadata.Sha256)).ToList();
			return TrustStoreFilter.ComputeDelta(
				coveredSet,
				applicable,
				unsupported,
				owned,
				instance,
				notes: "Git on Unix inherits system TLS/OpenSSL trust store.");
		}

		var gitExe = instance.Location ?? executableLocator.FindExecutable("git") ?? "git";
		var scoped = TryReadScopedGitConfig(gitExe, instance.Scope, out var configErr);
		var effective = TryReadEffectiveGitConfig(gitExe, out var effErr);
		var envOverride = _readEnv("GIT_SSL_BACKEND")?.Trim();

		if (configErr is not null || effErr is not null) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Notes: configErr ?? effErr);
		}

		var envConflicts = !string.IsNullOrWhiteSpace(envOverride)
			&& !string.Equals(envOverride, ExpectedBackend, StringComparison.OrdinalIgnoreCase);
		var isSchannel = !envConflicts
			&& string.Equals(scoped, ExpectedBackend, StringComparison.OrdinalIgnoreCase)
			&& string.Equals(effective, ExpectedBackend, StringComparison.OrdinalIgnoreCase);

		var blocked = isSchannel
			? new HashSet<string>(tlsDesired.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase)
			: new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		var note = envConflicts
			? $"GIT_SSL_BACKEND='{envOverride}' environment variable overrides git config; unset GIT_SSL_BACKEND or set it to 'schannel'."
			: $"Sets Git {(instance.Scope == TargetScope.User ? "--global" : "--system")} http.sslBackend=schannel so Git uses Windows native Disallowed store.";

		return TrustStoreFilter.ComputeDelta(blocked, tlsDesired, [], owned, instance, note);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		if (!IsWindows) {
			return new ApplyResult(plan.Instance, true, [], [], [], Notes: "VerifyOnly: Git inherits OS TLS trust store.");
		}

		var gitExe = plan.Instance.Location ?? executableLocator.FindExecutable("git")
			?? throw new AdapterOperationException("git executable not found.");
		var scope = plan.Instance.Scope;

		var envOverride = _readEnv("GIT_SSL_BACKEND")?.Trim();
		if (!string.IsNullOrWhiteSpace(envOverride)
			&& !string.Equals(envOverride, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
			throw new AdapterOperationException(
				$"Environment variable GIT_SSL_BACKEND='{envOverride}' overrides Git http.sslBackend; unset it or set it to 'schannel'.");
		}

		var current = TryReadScopedGitConfig(gitExe, scope, out var readErr);
		if (readErr is not null) {
			throw new AdapterOperationException(readErr);
		}

		var archived = new List<ArchivedCert>();
		var added = plan.ToAddSha256;
		var removed = plan.ToRemoveSha256;

		if (!string.Equals(current, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
			if (!string.IsNullOrWhiteSpace(current)
				&& !HasArchive(owned, ArchiveSslBackendKey)) {
				archived.Add(new ArchivedCert(ArchiveSslBackendKey, ArchiveSslBackendKey, Convert.ToBase64String(Encoding.UTF8.GetBytes(current))));
			}
			else if (!HasArchive(owned, ArchiveOwnedMarkerKey)) {
				archived.Add(new ArchivedCert(ArchiveOwnedMarkerKey, ArchiveOwnedMarkerKey, Convert.ToBase64String("owned"u8)));
			}

			var scopeFlag = scope == TargetScope.User ? "--global" : "--system";
			var res = RunGit(gitExe, ["config", scopeFlag, "http.sslBackend", ExpectedBackend]);
			if (res.ExitCode != 0) {
				throw new AdapterOperationException(
					$"Failed to set Git {scopeFlag} http.sslBackend=schannel (exit {res.ExitCode}): {res.StdErr.Trim()}");
			}
		}

		var effectiveAfter = TryReadEffectiveGitConfig(gitExe, out var effErr);
		if (effErr is not null) {
			throw new AdapterOperationException(effErr);
		}

		if (!string.Equals(effectiveAfter, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
			throw new AdapterOperationException(
				$"Git effective http.sslBackend is still '{effectiveAfter ?? "(unset)"}' after updating {(scope == TargetScope.User ? "--global" : "--system")} config (likely overridden by a higher-precedence --global or --local git config).");
		}

		return new ApplyResult(plan.Instance, true, added, removed, archived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		if (IsWindows) {
			var envOverride = _readEnv("GIT_SSL_BACKEND")?.Trim();
			if (!string.IsNullOrWhiteSpace(envOverride)
				&& !string.Equals(envOverride, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
				return new VerifyResult(
					instance,
					VerifyStatus.Drifted,
					[],
					[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
					[],
					Reason: $"Environment variable GIT_SSL_BACKEND='{envOverride}' overrides http.sslBackend; expected 'schannel'.");
			}

			var gitExe = instance.Location ?? executableLocator.FindExecutable("git") ?? "git";
			var effective = TryReadEffectiveGitConfig(gitExe, out var effErr);
			if (effErr is not null) {
				return new VerifyResult(
					instance,
					VerifyStatus.Unsupported,
					[],
					[],
					[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
					Reason: effErr);
			}

			if (!string.Equals(effective, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
				return new VerifyResult(
					instance,
					VerifyStatus.Drifted,
					[],
					[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
					[],
					Reason: $"Git http.sslBackend is '{effective ?? "(unset/openssl)"}'; expected 'schannel' to enforce Windows Disallowed store.");
			}
		}

		var osCov = osTrustChecker.EvaluateTlsCoverage(tlsDesired);
		if (osCov.MissingSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				osCov.CoveredSha256,
				osCov.MissingSha256,
				osCov.UnsupportedSha256,
				Reason: IsWindows
					? $"Git http.sslBackend=schannel is active, but Windows Disallowed store is missing {osCov.MissingSha256.Count} revoked cert(s)."
					: $"Git inherits OS trust store, which is missing {osCov.MissingSha256.Count} revoked cert(s).");
		}

		if (osCov.UnsupportedSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.PartiallyProtected,
				osCov.CoveredSha256,
				[],
				osCov.UnsupportedSha256,
				Reason: $"Git inherits PositiveTrustOnly Linux CA bundle ({osCov.UnsupportedSha256.Count} non-root TLS entries uncovered).");
		}

		return new VerifyResult(
			instance,
			IsWindows ? VerifyStatus.Protected : VerifyStatus.Inherited,
			osCov.CoveredSha256,
			[],
			[],
			Reason: IsWindows
				? "Git uses Windows SChannel (http.sslBackend=schannel) backed by verified Disallowed store."
				: "Git inherits OS TLS trust store (note: Homebrew curl/OpenSSL builds on macOS may require SSL_CERT_FILE).");
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		if (!IsWindows) {
			return;
		}

		// Never unset or alter pre-existing http.sslBackend=schannel that RevokeCNCerts did not write!
		if (owned.OwnedSha256.Count == 0 && owned.ArchivedCerts.Count == 0) {
			return;
		}

		var gitExe = instance.Location ?? executableLocator.FindExecutable("git");
		if (gitExe is null) {
			return;
		}

		var scope = owned.Scope ?? instance.Scope;
		var scopeFlag = scope == TargetScope.User ? "--global" : "--system";
		var prior = owned.ArchivedCerts.FirstOrDefault(static a => string.Equals(a.Alias, ArchiveSslBackendKey, StringComparison.Ordinal));
		if (prior is not null && !string.IsNullOrEmpty(prior.Base64Der)) {
			try {
				var priorVal = Encoding.UTF8.GetString(Convert.FromBase64String(prior.Base64Der));
				var res = RunGit(gitExe, ["config", scopeFlag, "http.sslBackend", priorVal]);
				if (res.ExitCode != 0) {
					throw new AdapterOperationException($"Failed to restore Git {scopeFlag} http.sslBackend='{priorVal}': {res.StdErr.Trim()}");
				}

				return;
			}
			catch (FormatException) {
				// Fall through to unset.
			}
		}

		if (!HasArchive(owned, ArchiveOwnedMarkerKey)) {
			return;
		}

		var current = TryReadScopedGitConfig(gitExe, scope, out var readErr);
		if (readErr is not null) {
			throw new AdapterOperationException(readErr);
		}

		if (string.Equals(current, ExpectedBackend, StringComparison.OrdinalIgnoreCase)) {
			var res = RunGit(gitExe, ["config", scopeFlag, "--unset", "http.sslBackend"]);
			if (res.ExitCode is not (0 or 5)) {
				throw new AdapterOperationException($"Failed to unset Git {scopeFlag} http.sslBackend: {res.StdErr.Trim()}");
			}
		}
	}

	private ProcessResult RunGit(string gitExe, IReadOnlyList<string> args) {
		try {
			return processRunner.Run(gitExe, args);
		}
		catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) {
			throw new AdapterOperationException($"Failed to execute git '{gitExe}': {ex.Message}", ex);
		}
	}

	private string? TryReadScopedGitConfig(string gitExe, TargetScope scope, out string? error) {
		error = null;
		var scopeFlag = scope == TargetScope.User ? "--global" : "--system";
		try {
			var res = processRunner.Run(gitExe, ["config", scopeFlag, "--get", "http.sslBackend"]);
			return res.ExitCode == 0 ? res.StdOut.Trim() : null;
		}
		catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) {
			error = $"Failed to execute git '{gitExe}': {ex.Message}";
			return null;
		}
	}

	private string? TryReadEffectiveGitConfig(string gitExe, out string? error) {
		error = null;
		try {
			var res = processRunner.Run(gitExe, ["config", "--get", "http.sslBackend"]);
			return res.ExitCode == 0 ? res.StdOut.Trim() : null;
		}
		catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) {
			error = $"Failed to execute git '{gitExe}': {ex.Message}";
			return null;
		}
	}

	private static bool HasArchive(AdapterLedgerEntry owned, string key) =>
		owned.ArchivedCerts.Any(a => string.Equals(a.Alias, key, StringComparison.Ordinal));
}
