namespace SaruKey.Setup;

public enum SasPolicyAction { InstallServicesPermission, AlreadyAllowed, RefuseExistingRestriction }
public sealed record SasRollbackPlan(bool RestorePolicy, object? PreviousValue, byte[]? PreviousMarker);
public static class SasPolicy
{
    // Existing values may be managed by Group Policy. Never replace a restrictive
    // or unrecognized value, even when setup itself is elevated.
    public static SasPolicyAction Decide(object? current) => current switch
    {
        null => SasPolicyAction.InstallServicesPermission,
        int value when value is 1 or 3 => SasPolicyAction.AlreadyAllowed,
        _ => SasPolicyAction.RefuseExistingRestriction
    };
    public static bool CanRestore(object? current, int installed) => current is int value && value == installed;
    public static SasRollbackPlan PlanRollback(object? current, object? previousValue, byte[]? previousMarker) =>
        new(CanRestore(current, 1), previousValue, previousMarker?.ToArray());
}
