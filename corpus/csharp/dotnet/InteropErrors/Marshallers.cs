// SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2027 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 69f06634-a50f-4b09-b98b-409166686f41
// Created: 2027

// COMPONENT: ForePassCorpusInteropErrorsMarshallers
// PURPOSE: The cases of the runtime's analyzers for custom marshallers, SYSLIB1055 to SYSLIB1061 (#546). Each is
//   an error by default.
// RELATES: [[ForePassFixtureCorpus]]

// A planted defect for the fixture corpus. ForePass never runs this code.

using System.Globalization;
using System.Runtime.InteropServices.Marshalling;

namespace Corpus.InteropErrors;

// ruleid: dotnet:RCS1060, dotnet:RCS1223 here-ruleid: dotnet:RCS1181
public sealed class Widget
{
    public int Value { get; init; }
}

// ok: dotnet:SYSLIB1055, dotnet:SYSLIB1056 here-ruleid: dotnet:RCS1181
// ok: dotnet:SYSLIB1057, dotnet:SYSLIB1060, dotnet:SYSLIB1061
[CustomMarshaller(typeof(Widget), MarshalMode.Default, typeof(WidgetMarshaller))]
// ruleid: dotnet:RCS1060
public static class WidgetMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static int ConvertToUnmanaged(Widget managed) => managed.Value;

    public static Widget ConvertToManaged(int unmanaged) => new() { Value = unmanaged };
}

// ruleid: dotnet:SYSLIB1055 here-ruleid: dotnet:RCS1181
[CustomMarshaller(typeof(Widget), MarshalMode.Default, null!)]
// ruleid: dotnet:RCS1060
public static class NullMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static int ConvertToUnmanaged(Widget managed) => managed.Value;

    public static Widget ConvertToManaged(int unmanaged) => new() { Value = unmanaged };
}

// ruleid: dotnet:SYSLIB1060 here-ruleid: dotnet:RCS1181
[CustomMarshaller(typeof(Widget), MarshalMode.Default, typeof(InstanceMarshaller))]
// ruleid: dotnet:CA1052, dotnet:RCS1060, dotnet:RCS1223
public class InstanceMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static int ConvertToUnmanaged(Widget managed) => managed.Value;

    public static Widget ConvertToManaged(int unmanaged) => new() { Value = unmanaged };
}

// Each of these rules reports the attribute that names the marshaller. here-ruleid: dotnet:RCS1181
// ruleid: dotnet:SYSLIB1056
[CustomMarshaller(typeof(Widget), MarshalMode.Default, typeof(ManagedMarshaller))]
// ruleid: dotnet:RCS1060
public static class ManagedMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static string ConvertToUnmanaged(Widget managed) => managed.Value.ToString(CultureInfo.InvariantCulture);

    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static Widget ConvertToManaged(string unmanaged) => new() { Value = unmanaged.Length };
}

// ruleid: dotnet:SYSLIB1057 here-ruleid: dotnet:RCS1181
[CustomMarshaller(typeof(Widget), MarshalMode.ManagedToUnmanagedIn, typeof(EmptyMarshaller))]
// ruleid: dotnet:RCS1060
public static class EmptyMarshaller
// ruleid: dotnet:RCS1251
{
}

// ruleid: dotnet:SYSLIB1061 here-ruleid: dotnet:RCS1181
[CustomMarshaller(typeof(Widget), MarshalMode.Default, typeof(MismatchMarshaller))]
// ruleid: dotnet:RCS1060
public static class MismatchMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static int ConvertToUnmanaged(Widget managed) => managed.Value;

    public static Widget ConvertToManaged(long unmanaged) => new() { Value = (int)unmanaged };
}

// ruleid: dotnet:SYSLIB1058 here-ruleid: dotnet:RCS1181
[NativeMarshalling(typeof(Widget))]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Gadget
{
    public int Value { get; init; }
}

// ok: dotnet:SYSLIB1058 here-ruleid: dotnet:RCS1181
[NativeMarshalling(typeof(ToolMarshaller))]
// ruleid: dotnet:RCS1060, dotnet:RCS1223
public sealed class Tool
{
    public int Value { get; init; }
}

[CustomMarshaller(typeof(Tool), MarshalMode.Default, typeof(ToolMarshaller))]
// ruleid: dotnet:RCS1060
public static class ToolMarshaller
{
    // ruleid: dotnet:CA1062 here-ruleid: dotnet:RCS1181
    public static int ConvertToUnmanaged(Tool managed) => managed.Value;

    public static Tool ConvertToManaged(int unmanaged) => new() { Value = unmanaged };
}
