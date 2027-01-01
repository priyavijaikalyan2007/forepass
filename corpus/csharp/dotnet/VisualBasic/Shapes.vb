' SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
' SPDX-FileCopyrightText: 2027 Outcrop Inc
' SPDX-License-Identifier: GPL-3.0-or-later
' Repository: forepass
' File GUID: b694719e-96ea-47b8-a190-89f682003dff
' Created: 2027

' COMPONENT: ForePassCorpusVisualBasicShapes
' PURPOSE: The cases of CA2258: Visual Basic does not support an interface for dynamic casting (#546).
' RELATES: [[ForePassFixtureCorpus]]

' A planted defect for the fixture corpus. ForePass never runs this code.

Imports System.Runtime.InteropServices

Public Interface IShape
    Function Area() As Integer
End Interface

' A comment between an attribute and its declaration is a syntax error, so the attribute shares the line.
' ruleid: dotnet:CA2258
<DynamicInterfaceCastableImplementation> Public Interface IShapeImplementation
    Inherits IShape
End Interface

' ok: dotnet:CA2258
Public Interface IPlainShape
    Inherits IShape
End Interface
