-- Generated from the application model. For reference only. First launch creates the schema automatically.
CREATE TABLE [AspNetRoles] (
    [Id] nvarchar(450) NOT NULL,
    [Name] nvarchar(256) NULL,
    [NormalizedName] nvarchar(256) NULL,
    [ConcurrencyStamp] nvarchar(max) NULL,
    CONSTRAINT [PK_AspNetRoles] PRIMARY KEY ([Id])
);
GO


CREATE TABLE [AspNetUsers] (
    [Id] nvarchar(450) NOT NULL,
    [FirstName] nvarchar(50) NOT NULL,
    [LastName] nvarchar(50) NOT NULL,
    [UserName] nvarchar(256) NULL,
    [NormalizedUserName] nvarchar(256) NULL,
    [Email] nvarchar(256) NULL,
    [NormalizedEmail] nvarchar(256) NULL,
    [EmailConfirmed] bit NOT NULL,
    [PasswordHash] nvarchar(max) NULL,
    [SecurityStamp] nvarchar(max) NULL,
    [ConcurrencyStamp] nvarchar(max) NULL,
    [PhoneNumber] nvarchar(max) NULL,
    [PhoneNumberConfirmed] bit NOT NULL,
    [TwoFactorEnabled] bit NOT NULL,
    [LockoutEnd] datetimeoffset NULL,
    [LockoutEnabled] bit NOT NULL,
    [AccessFailedCount] int NOT NULL,
    CONSTRAINT [PK_AspNetUsers] PRIMARY KEY ([Id])
);
GO


CREATE TABLE [Projects] (
    [Id] int NOT NULL IDENTITY,
    [Name] nvarchar(80) NOT NULL,
    [Created] bigint NOT NULL,
    CONSTRAINT [PK_Projects] PRIMARY KEY ([Id])
);
GO


CREATE TABLE [AspNetRoleClaims] (
    [Id] int NOT NULL IDENTITY,
    [RoleId] nvarchar(450) NOT NULL,
    [ClaimType] nvarchar(max) NULL,
    [ClaimValue] nvarchar(max) NULL,
    CONSTRAINT [PK_AspNetRoleClaims] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_AspNetRoleClaims_AspNetRoles_RoleId] FOREIGN KEY ([RoleId]) REFERENCES [AspNetRoles] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [AspNetUserClaims] (
    [Id] int NOT NULL IDENTITY,
    [UserId] nvarchar(450) NOT NULL,
    [ClaimType] nvarchar(max) NULL,
    [ClaimValue] nvarchar(max) NULL,
    CONSTRAINT [PK_AspNetUserClaims] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_AspNetUserClaims_AspNetUsers_UserId] FOREIGN KEY ([UserId]) REFERENCES [AspNetUsers] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [AspNetUserLogins] (
    [LoginProvider] nvarchar(450) NOT NULL,
    [ProviderKey] nvarchar(450) NOT NULL,
    [ProviderDisplayName] nvarchar(max) NULL,
    [UserId] nvarchar(450) NOT NULL,
    CONSTRAINT [PK_AspNetUserLogins] PRIMARY KEY ([LoginProvider], [ProviderKey]),
    CONSTRAINT [FK_AspNetUserLogins_AspNetUsers_UserId] FOREIGN KEY ([UserId]) REFERENCES [AspNetUsers] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [AspNetUserRoles] (
    [UserId] nvarchar(450) NOT NULL,
    [RoleId] nvarchar(450) NOT NULL,
    CONSTRAINT [PK_AspNetUserRoles] PRIMARY KEY ([UserId], [RoleId]),
    CONSTRAINT [FK_AspNetUserRoles_AspNetRoles_RoleId] FOREIGN KEY ([RoleId]) REFERENCES [AspNetRoles] ([Id]) ON DELETE CASCADE,
    CONSTRAINT [FK_AspNetUserRoles_AspNetUsers_UserId] FOREIGN KEY ([UserId]) REFERENCES [AspNetUsers] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [AspNetUserTokens] (
    [UserId] nvarchar(450) NOT NULL,
    [LoginProvider] nvarchar(450) NOT NULL,
    [Name] nvarchar(450) NOT NULL,
    [Value] nvarchar(max) NULL,
    CONSTRAINT [PK_AspNetUserTokens] PRIMARY KEY ([UserId], [LoginProvider], [Name]),
    CONSTRAINT [FK_AspNetUserTokens_AspNetUsers_UserId] FOREIGN KEY ([UserId]) REFERENCES [AspNetUsers] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Blocks] (
    [Id] int NOT NULL IDENTITY,
    [ProjectId] int NOT NULL,
    [Ip] nvarchar(45) NOT NULL,
    [Reason] nvarchar(max) NOT NULL,
    [Created] bigint NOT NULL,
    CONSTRAINT [PK_Blocks] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_Blocks_Projects_ProjectId] FOREIGN KEY ([ProjectId]) REFERENCES [Projects] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Files] (
    [Id] int NOT NULL IDENTITY,
    [ProjectId] int NOT NULL,
    [Name] nvarchar(max) NOT NULL,
    [UploadedBy] nvarchar(max) NOT NULL,
    [Uploaded] bigint NOT NULL,
    [Status] nvarchar(max) NOT NULL,
    [Progress] int NOT NULL,
    [Requests] int NOT NULL,
    [Skipped] int NOT NULL,
    [Detections] int NOT NULL,
    [DurationMs] bigint NOT NULL,
    CONSTRAINT [PK_Files] PRIMARY KEY ([Id]),
    CONSTRAINT [AK_Files_ProjectId_Id] UNIQUE ([ProjectId], [Id]),
    CONSTRAINT [FK_Files_Projects_ProjectId] FOREIGN KEY ([ProjectId]) REFERENCES [Projects] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Members] (
    [ProjectId] int NOT NULL,
    [UserId] nvarchar(450) NOT NULL,
    [Role] int NOT NULL,
    CONSTRAINT [PK_Members] PRIMARY KEY ([ProjectId], [UserId]),
    CONSTRAINT [FK_Members_AspNetUsers_UserId] FOREIGN KEY ([UserId]) REFERENCES [AspNetUsers] ([Id]) ON DELETE CASCADE,
    CONSTRAINT [FK_Members_Projects_ProjectId] FOREIGN KEY ([ProjectId]) REFERENCES [Projects] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Notices] (
    [Id] int NOT NULL IDENTITY,
    [ProjectId] int NOT NULL,
    [Created] bigint NOT NULL,
    [Message] nvarchar(max) NOT NULL,
    CONSTRAINT [PK_Notices] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_Notices_Projects_ProjectId] FOREIGN KEY ([ProjectId]) REFERENCES [Projects] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Feed] (
    [Id] int NOT NULL IDENTITY,
    [FileId] int NOT NULL,
    [Detected] bigint NOT NULL,
    [Ip] nvarchar(max) NOT NULL,
    [Method] nvarchar(max) NOT NULL,
    [Path] nvarchar(max) NOT NULL,
    [StatusCode] int NOT NULL,
    CONSTRAINT [PK_Feed] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_Feed_Files_FileId] FOREIGN KEY ([FileId]) REFERENCES [Files] ([Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Threats] (
    [Id] int NOT NULL IDENTITY,
    [ProjectId] int NOT NULL,
    [FileId] int NOT NULL,
    [Detected] bigint NOT NULL,
    [Ip] nvarchar(45) NOT NULL,
    [Method] nvarchar(max) NOT NULL,
    [Path] nvarchar(max) NOT NULL,
    [Category] nvarchar(max) NOT NULL,
    [Severity] nvarchar(max) NOT NULL,
    [Resolved] bit NOT NULL,
    CONSTRAINT [PK_Threats] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_Threats_Files_ProjectId_FileId] FOREIGN KEY ([ProjectId], [FileId]) REFERENCES [Files] ([ProjectId], [Id]) ON DELETE CASCADE
);
GO


CREATE TABLE [Traffic] (
    [FileId] int NOT NULL,
    [Minute] bigint NOT NULL,
    [Requests] int NOT NULL,
    CONSTRAINT [PK_Traffic] PRIMARY KEY ([FileId], [Minute]),
    CONSTRAINT [FK_Traffic_Files_FileId] FOREIGN KEY ([FileId]) REFERENCES [Files] ([Id]) ON DELETE CASCADE
);
GO


CREATE INDEX [IX_AspNetRoleClaims_RoleId] ON [AspNetRoleClaims] ([RoleId]);
GO


CREATE UNIQUE INDEX [RoleNameIndex] ON [AspNetRoles] ([NormalizedName]) WHERE [NormalizedName] IS NOT NULL;
GO


CREATE INDEX [IX_AspNetUserClaims_UserId] ON [AspNetUserClaims] ([UserId]);
GO


CREATE INDEX [IX_AspNetUserLogins_UserId] ON [AspNetUserLogins] ([UserId]);
GO


CREATE INDEX [IX_AspNetUserRoles_RoleId] ON [AspNetUserRoles] ([RoleId]);
GO


CREATE INDEX [EmailIndex] ON [AspNetUsers] ([NormalizedEmail]);
GO


CREATE UNIQUE INDEX [UserNameIndex] ON [AspNetUsers] ([NormalizedUserName]) WHERE [NormalizedUserName] IS NOT NULL;
GO


CREATE UNIQUE INDEX [IX_Blocks_ProjectId_Ip] ON [Blocks] ([ProjectId], [Ip]);
GO


CREATE INDEX [IX_Feed_FileId] ON [Feed] ([FileId]);
GO


CREATE INDEX [IX_Members_UserId] ON [Members] ([UserId]);
GO


CREATE INDEX [IX_Notices_ProjectId] ON [Notices] ([ProjectId]);
GO


CREATE INDEX [IX_Threats_ProjectId_Detected] ON [Threats] ([ProjectId], [Detected]);
GO


CREATE INDEX [IX_Threats_ProjectId_FileId] ON [Threats] ([ProjectId], [FileId]);
GO


