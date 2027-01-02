' SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
' SPDX-FileCopyrightText: 2027 Outcrop Inc
' SPDX-License-Identifier: GPL-3.0-or-later
' Repository: forepass
' File GUID: 6d943441-5ebf-4e1b-90b3-b9b9ffb66ada
' Created: 2027

' COMPONENT: ForePassCorpusVisualBasicUnused
' PURPOSE: The cases of the Visual Basic warnings for code that nothing uses, row T06-04 (#551).
' RELATES: [[ForePassFixtureCorpus]]

' A planted defect for the fixture corpus. ForePass never runs this code.

''' <summary>Locals that nothing uses, beside used ones.</summary>
Public Module Locals
    ''' <summary>Declares a local that nothing uses.</summary>
    ''' <returns>One.</returns>
    Public Function Unused() As Integer
        ' ruleid: dotnet:BC42024
        Dim spare As Integer
        Return 1
    End Function

    ''' <summary>Declares a local that it returns.</summary>
    ''' <returns>Two.</returns>
    Public Function Used() As Integer
        ' ok: dotnet:BC42024
        Dim total As Integer = 2
        Return total
    End Function

    ''' <summary>Declares a constant that nothing uses.</summary>
    ''' <returns>One.</returns>
    Public Function UnusedConstant() As Integer
        ' ruleid: dotnet:BC42099
        Const Limit As Integer = 3
        Return 1
    End Function

    ''' <summary>Declares a constant that it returns.</summary>
    ''' <returns>Three.</returns>
    Public Function UsedConstant() As Integer
        ' ok: dotnet:BC42099
        Const Limit As Integer = 3
        Return Limit
    End Function
End Module
