using System.Runtime.CompilerServices;
using MVC.PqcCheck.Core;

namespace MVC.PqcCheck.Tests;

/// <summary>Die bestehenden Tests prüfen deutsche Texte; unabhängig von der Systemsprache des Build-Rechners.</summary>
internal static class SpracheStandard
{
    [ModuleInitializer]
    internal static void Init() => L.SetDefault(Language.De);
}
