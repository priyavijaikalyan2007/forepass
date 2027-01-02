' SPDX-FileCopyrightText: 2027 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
' SPDX-FileCopyrightText: 2027 Outcrop Inc
' SPDX-License-Identifier: GPL-3.0-or-later
' Repository: forepass
' File GUID: 939552b7-e831-4a45-a90e-b85d5bd40310
' Created: 2027

' COMPONENT: ForePassCorpusVisualBasicObsolete
' PURPOSE: The cases of the Visual Basic warnings for a deprecated API, row T06-09 (#551).
' RELATES: [[ForePassFixtureCorpus]]

' A planted defect for the fixture corpus. ForePass never runs this code.

''' <summary>Members that the Obsolete attribute marks, beside current ones.</summary>
Public Class OldApi
    ''' <summary>An old value.</summary>
    ''' <returns>One.</returns>
    <Obsolete("Use NewValue.")> Public Shared Function OldValue() As Integer
        Return 1
    End Function

    ''' <summary>An older value.</summary>
    ''' <returns>Two.</returns>
    <Obsolete> Public Shared Function AncientValue() As Integer ' here-ruleid: dotnet:CA1041
        Return 2
    End Function

    ''' <summary>The current value.</summary>
    ''' <returns>Three.</returns>
    Public Shared Function NewValue() As Integer
        Return 3
    End Function

    ''' <summary>A limit whose setter is obsolete, with a message.</summary>
    Public Property Limit As Integer
        Get
            Return 1
        End Get
        <Obsolete("Set it in the config.")> Set(value As Integer)
        End Set
    End Property

    ''' <summary>A depth whose setter is obsolete.</summary>
    Public Property Depth As Integer
        Get
            Return 1
        End Get
        <Obsolete> Set(value As Integer) ' here-ruleid: dotnet:CA1041
        End Set
    End Property
End Class

''' <summary>Calls to the members of OldApi.</summary>
Public Module Callers
    ''' <summary>Calls an obsolete member with a message.</summary>
    ''' <returns>The value.</returns>
    Public Function UseOld() As Integer
        ' ruleid: dotnet:BC40000
        Return OldApi.OldValue()
    End Function

    ''' <summary>Calls an obsolete member.</summary>
    ''' <returns>The value.</returns>
    Public Function UseAncient() As Integer
        ' ruleid: dotnet:BC40008
        Return OldApi.AncientValue()
    End Function

    ''' <summary>Calls the current member.</summary>
    ''' <returns>The value.</returns>
    Public Function UseNew() As Integer
        ' ok: dotnet:BC40000, dotnet:BC40008
        Return OldApi.NewValue()
    End Function

    ''' <summary>Sets a limit through an obsolete setter with a message.</summary>
    ''' <param name="api">The API.</param>
    Public Sub SetLimit(api As OldApi)
        ' ruleid: dotnet:BC40019
        api.Limit = 2 ' here-ruleid: dotnet:CA1062
    End Sub

    ''' <summary>Reads a limit through its current getter.</summary>
    ''' <param name="api">The API.</param>
    ''' <returns>The limit.</returns>
    Public Function GetLimit(api As OldApi) As Integer
        ' ok: dotnet:BC40019
        Return api.Limit ' here-ruleid: dotnet:CA1062
    End Function

    ''' <summary>Sets a depth through an obsolete setter.</summary>
    ''' <param name="api">The API.</param>
    Public Sub SetDepth(api As OldApi)
        ' ruleid: dotnet:BC40020
        api.Depth = 2 ' here-ruleid: dotnet:CA1062
    End Sub

    ''' <summary>Reads a depth through its current getter.</summary>
    ''' <param name="api">The API.</param>
    ''' <returns>The depth.</returns>
    Public Function GetDepth(api As OldApi) As Integer
        ' ok: dotnet:BC40020
        Return api.Depth ' here-ruleid: dotnet:CA1062
    End Function

    ''' <summary>Casts a value type to its own type.</summary>
    ''' <param name="value">The value.</param>
    ''' <returns>The value.</returns>
    Public Function SameCast(value As Integer) As Integer
        ' ruleid: dotnet:BC42349
        Return DirectCast(value, Integer)
    End Function

    ''' <summary>Unboxes a value.</summary>
    ''' <param name="value">The boxed value.</param>
    ''' <returns>The value.</returns>
    Public Function Unbox(value As Object) As Integer
        ' ok: dotnet:BC42349
        Return DirectCast(value, Integer)
    End Function
End Module

''' <summary>A base whose parameterless constructor is obsolete.</summary>
Public Class ObsoleteBase
    ''' <summary>The obsolete constructor.</summary>
    <Obsolete> Public Sub New() ' here-ruleid: dotnet:CA1041
    End Sub

    ''' <summary>The current constructor.</summary>
    ''' <param name="size">The size.</param>
    Public Sub New(size As Integer)
    End Sub
End Class

''' <summary>A base whose parameterless constructor is obsolete, with a message.</summary>
Public Class NoticedBase
    ''' <summary>The obsolete constructor.</summary>
    <Obsolete("Pass a size.")> Public Sub New()
    End Sub

    ''' <summary>The current constructor.</summary>
    ''' <param name="size">The size.</param>
    Public Sub New(size As Integer)
    End Sub
End Class

''' <summary>A child that declares no constructor.</summary>
Public Class ImplicitChild ' here-ruleid: dotnet:BC41001
    Inherits ObsoleteBase
End Class

''' <summary>A child that declares no constructor, of a base with a message.</summary>
Public Class ImplicitNoticedChild ' here-ruleid: dotnet:BC41002
    Inherits NoticedBase
End Class

''' <summary>A child whose constructor calls the current base constructor.</summary>
Public Class ExplicitChild ' here-ok: dotnet:BC41001
    Inherits ObsoleteBase

    ''' <summary>Calls the current base constructor.</summary>
    Public Sub New() ' here-ok: dotnet:BC41003
        MyBase.New(1)
    End Sub
End Class

''' <summary>A child whose constructor calls the current base constructor, of a base with a message.</summary>
Public Class ExplicitNoticedChild ' here-ok: dotnet:BC41002
    Inherits NoticedBase

    ''' <summary>Calls the current base constructor.</summary>
    Public Sub New() ' here-ok: dotnet:BC41004
        MyBase.New(1)
    End Sub
End Class

''' <summary>A child whose constructor calls no base constructor.</summary>
Public Class QuietChild
    Inherits ObsoleteBase

    ''' <summary>Calls no base constructor.</summary>
    ''' <param name="name">A name.</param>
    Public Sub New(name As String) ' here-ruleid: dotnet:BC41003
    End Sub
End Class

''' <summary>A child whose constructor calls no base constructor, of a base with a message.</summary>
Public Class QuietNoticedChild
    Inherits NoticedBase

    ''' <summary>Calls no base constructor.</summary>
    ''' <param name="name">A name.</param>
    Public Sub New(name As String) ' here-ruleid: dotnet:BC41004
    End Sub
End Class
