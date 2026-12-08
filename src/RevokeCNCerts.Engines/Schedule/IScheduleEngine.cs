using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Engines.Schedule;

public sealed record ScheduleStatus(bool Installed, string Backend, string? Details);

public interface IScheduleEngine {
	ScheduleStatus Install(string executablePath, TargetScope scope);
	ScheduleStatus Remove(TargetScope scope);
	ScheduleStatus GetStatus(TargetScope scope);
}