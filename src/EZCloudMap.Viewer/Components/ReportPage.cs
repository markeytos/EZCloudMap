using EZCloudMap.Core.Analysis;
using EZCloudMap.Viewer.Services;
using Microsoft.AspNetCore.Components;

namespace EZCloudMap.Viewer.Components;

/// Base for every page that shows the open snapshot. Redraws when another one is opened.
public abstract class ReportPage : ComponentBase, IDisposable
{
    [Inject]
    protected TenantState TenantState { get; set; } = null!;

    protected TenantReport? Report
    {
        get { return TenantState.Report; }
    }

    protected override void OnInitialized()
    {
        TenantState.Changed += OnTenantChanged;
    }

    protected virtual void OnTenantChanged()
    {
        StateHasChanged();
    }

    public void Dispose()
    {
        TenantState.Changed -= OnTenantChanged;
        GC.SuppressFinalize(this);
    }
}
