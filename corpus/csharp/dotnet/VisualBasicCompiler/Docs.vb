' SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
' SPDX-FileCopyrightText: 2027 Outcrop Inc
' SPDX-License-Identifier: GPL-3.0-or-later
' Repository: forepass
' File GUID: f29f6050-4ef9-4ad6-9ad6-8a7630f80ac4
' Created: 2027

' COMPONENT: ForePassCorpusVisualBasicDocs
' PURPOSE: The cases of the Visual Basic warnings for a documentation comment, row T06-17 (#551).
' RELATES: [[ForePassFixtureCorpus]]

' A planted defect for the fixture corpus. ForePass never runs this code.

''' <summary>Members whose documentation comments the compiler warns about, beside sound ones.</summary>
Public Class Docs
    ''' <summary>A comment with a plain comment after it.</summary> here-ruleid: dotnet:BC42300
    ' A plain comment between the block and its member.
    Public Sub Gap() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>A comment right above its member.</summary> here-ok: dotnet:BC42300, dotnet:BC42301, dotnet:BC42302
    Public Sub NoGap() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>The first block.</summary> here-ruleid: dotnet:BC42301
    ' A plain comment splits the blocks.
    ''' <summary>The second block.</summary>
    Public Sub TwoBlocks() ' here-ruleid: dotnet:CA1822
    End Sub

    Public Sub Trailing() ''' <summary>After code.</summary> here-ruleid: dotnet:BC42302, dotnet:CA1822
    End Sub

    ''' <summary>A method with a comment inside it.</summary>
    Public Sub Inside() ' here-ruleid: dotnet:CA1822
        ''' <summary>A comment inside a method.</summary> here-ruleid: dotnet:BC42303
    End Sub

    ''' <summary>Text with a wrong end tag.</sumary> here-ruleid: dotnet:BC42304
    Public Sub Malformed() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Names a parameter twice.</summary>
    ''' <param name="value">The value.</param>
    ''' <param name="value">The value again.</param> here-ruleid: dotnet:BC42305
    Public Sub Twice(value As Integer) ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Names each parameter once.</summary>
    ''' <param name="value">The value.</param> here-ok: dotnet:BC42305, dotnet:BC42307, dotnet:BC42308
    Public Sub Once(value As Integer) ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Names a parameter that does not exist.</summary>
    ''' <param name="missing">Nothing.</param> here-ruleid: dotnet:BC42307
    Public Sub Stranger() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>A parameter tag with no name.</summary>
    ''' <param>The value.</param> here-ruleid: dotnet:BC42308
    Public Sub Nameless(value As Integer) ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Refers to <see cref="Missing"/>.</summary> here-ruleid: dotnet:BC42309
    Public Sub Unknown() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Refers to <see cref="NoGap"/>.</summary> here-ok: dotnet:BC42309, dotnet:BC42303, dotnet:BC42304
    Public Sub Known() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <include file="Included.xml"/> here-ruleid: dotnet:BC42310
    Public Sub NoPath() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <include file="Included.xml" path="docs/member[@name='Present']/*"/> here-ok: dotnet:BC42310, dotnet:BC42320
    Public Sub Present() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <include file="Cycle.xml" path="docs/member[@name='Loop']/*"/>
    Public Sub Looped() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>A value that callers only set.</summary>
    ''' <returns>Nothing.</returns> here-ruleid: dotnet:BC42313
    Public WriteOnly Property Sink As Integer ' here-ruleid: dotnet:CA1044, dotnet:CA1822
        Set(value As Integer)
        End Set
    End Property

    ''' <summary>A value that callers read.</summary>
    ''' <returns>The value.</returns> here-ok: dotnet:BC42313
    Public ReadOnly Property Source As Integer ' here-ruleid: dotnet:CA1822
        Get
            Return 1
        End Get
    End Property

    ''' <summary>Names a type parameter that does not exist.</summary>
    ''' <typeparam name="U">Nothing.</typeparam> here-ruleid: dotnet:BC42317
    Public Sub Generic(Of T)() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>Names its type parameter.</summary>
    ''' <typeparam name="T">The type.</typeparam> here-ok: dotnet:BC42317, dotnet:BC42318
    Public Sub Named(Of T)() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>A type parameter tag with no name.</summary>
    ''' <typeparam>The type.</typeparam> here-ruleid: dotnet:BC42318
    Public Sub Unnamed(Of T)() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>An exception tag with no cref.</summary>
    ''' <exception>On a bad day.</exception> here-ruleid: dotnet:BC42319
    Public Sub Fails() ' here-ruleid: dotnet:CA1822
    End Sub

    ''' <summary>An exception tag with a cref.</summary>
    ''' <exception cref="InvalidOperationException">On a bad day.</exception> here-ok: dotnet:BC42319
    Public Sub Throws() ' here-ruleid: dotnet:CA1822
    End Sub

End Class

''' <summary>A box of one type.</summary> here-ok: dotnet:BC42306, dotnet:BC42312, dotnet:BC42314
''' <typeparam name="T">The type.</typeparam>
Public Class Box(Of T)
    ''' <summary>Refers to <see cref="T"/>.</summary> here-ruleid: dotnet:BC42375
    Public Sub Typed()
    End Sub

    ''' <summary>Refers to <typeparamref name="T"/>.</summary> here-ok: dotnet:BC42375
    Public Sub TypeReferred()
    End Sub
End Class

''' <summary>A class whose parameter tag does not belong on a class.</summary>
''' <param name="value">Nothing.</param> here-ruleid: dotnet:BC42306
Public Class Misplaced
End Class

''' <summary>The first part of a partial class.</summary> here-ruleid: dotnet:BC42314
Partial Public Class Split
End Class

''' <summary>The second part of a partial class.</summary> here-ruleid: dotnet:BC42314
Partial Public Class Split
End Class

''' <summary>A native call.</summary>
Public Module Native ' here-ruleid: dotnet:CA1060
    ''' <summary>Beeps.</summary>
    ''' <returns>Nothing.</returns> here-ruleid: dotnet:BC42315
    Public Declare Sub Beep Lib "kernel32" () ' here-ruleid: dotnet:CA1401

    ''' <summary>Beeps with no returns tag.</summary> here-ok: dotnet:BC42315
    Public Declare Sub Chime Lib "kernel32" Alias "Beep" () ' here-ruleid: dotnet:CA1401
End Module

''' <summary>A comment that precedes no member.</summary> here-ruleid: dotnet:BC42312
