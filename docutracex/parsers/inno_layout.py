"""Record layouts of Inno Setup's setup-0 data, by the version in the Setup ID.

Generated from Inno Setup's own ``Struct.pas`` at each release tag (5.4.3 to 7.2), not written by hand: do not
edit. Each record is ``(since version, fields)``; fields are ``Name`` (String), ``Name:A`` (AnsiString), ``Name:u4`` /
``:i4`` (integer of n bytes), ``:x16`` (raw bytes), ``:e=a,b`` (1-byte enumeration) and ``:s4=a,b`` (set of n bytes, one bit
per value). On disk the strings of a record come first (Unicode ones, then Ansi), then the rest, packed.
"""

from __future__ import annotations

Layout = list[tuple[tuple[int, int, int], str]]

UNICODE: dict[str, Layout] = {
    "Header": [
      ((5, 4, 2), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:u4 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage")),
      ((5, 5, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 "
        "NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive")),
      ((5, 5, 6), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 "
        "NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive")),
      ((5, 5, 7), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 "
        "NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied "
        "PasswordHash:x20 PasswordSalt:x8 ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 "
        "UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest ShowLanguageDialog:e=slYes,slNo,slAuto "
        "LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "DisableDirPage:e=dpAuto,dpNo,dpYes DisableProgramGroupPage:e=dpAuto,dpNo,dpYes "
        "UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive,"
        "shForceCloseApplications")),
      ((6, 0, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A NumLanguageEntries:i4 "
        "NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 "
        "NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 NumFileLocationEntries:i4 NumIconEntries:i4 "
        "NumIniEntries:i4 NumRegistryEntries:i4 NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 "
        "NumRunEntries:i4 NumUninstallRunEntries:i4 MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 BackColor:i4 BackColor2:i4 WizardStyle:e=wsClassic,wsModern "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "DisableDirPage:e=dpAuto,dpNo,dpYes DisableProgramGroupPage:e=dpAuto,dpNo,dpYes "
        "UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,shUsePreviousAppDir,"
        "shBackColorHorizontal,shUsePreviousGroup,shUpdateUninstallLogAppName,shUsePreviousSetupType,"
        "shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,shShowComponentSizes,"
        "shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,"
        "shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,"
        "shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,"
        "shAppendDefaultGroupName,shEncryptionUsed,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive,"
        "shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,shWizardResizable")),
      ((6, 3, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 "
        "NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardStyle:e=wsClassic,wsModern WizardSizePercentX:i4 "
        "WizardSizePercentY:i4 WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied PasswordHash:x20 "
        "PasswordSalt:x8 ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 "
        "UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s7=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,shUsePreviousAppDir,"
        "shBackColorHorizontal,shUsePreviousGroup,shUpdateUninstallLogAppName,shUsePreviousSetupType,"
        "shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,shShowComponentSizes,"
        "shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,"
        "shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,"
        "shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,"
        "shAppendDefaultGroupName,shEncryptionUsed,shSetupLogging,shSignedUninstaller,shUsePreviousLanguage,"
        "shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive,"
        "shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,shWizardResizable,shUninstallLogging")),
      ((6, 4, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 "
        "NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardStyle:e=wsClassic,wsModern WizardSizePercentX:i4 WizardSizePercentY:i4 "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied PasswordTest:i4 EncryptionKDFSalt:x16 "
        "EncryptionKDFIterations:i4 EncryptionBaseNonce.RandomXorStartOffset:i8 "
        "EncryptionBaseNonce.RandomXorFirstSlice:i4 EncryptionBaseNonce.RemainingRandom:x12 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shEncryptionUsed,shSetupLogging,"
        "shSignedUninstaller,shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,"
        "shRestartApplications,shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,"
        "shUsePreviousPrivileges,shWizardResizable,shUninstallLogging")),
      ((6, 4, 2), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes LicenseText:A "
        "InfoBeforeText:A InfoAfterText:A CompiledCodeText:A NumLanguageEntries:i4 NumCustomMessageEntries:i4 "
        "NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 "
        "NumFileEntries:i4 NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardStyle:e=wsClassic,wsModern WizardSizePercentX:i4 WizardSizePercentY:i4 "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied PasswordTest:i4 EncryptionKDFSalt:x16 "
        "EncryptionKDFIterations:i4 EncryptionBaseNonce.RandomXorStartOffset:i8 "
        "EncryptionBaseNonce.RandomXorFirstSlice:i4 EncryptionBaseNonce.RemainingRandom:x12 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shEncryptionUsed,shSetupLogging,"
        "shSignedUninstaller,shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,"
        "shRestartApplications,shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,"
        "shUsePreviousPrivileges,shWizardResizable,shUninstallLogging")),
      ((6, 5, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardStyle:e=wsClassic,wsModern WizardSizePercentX:i4 WizardSizePercentY:i4 "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied ExtraDiskSpaceRequired:i8 "
        "SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shWizardResizable,shUninstallLogging")),
      ((6, 5, 2), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardStyle:e=wsClassic,wsModern WizardSizePercentX:i4 WizardSizePercentY:i4 "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 "
        "UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shWizardResizable,shUninstallLogging")),
      ((6, 6, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 "
        "UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,"
        "shWizardLightButtonsUnstyled")),
      ((6, 6, 1), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 WizardImageOpacity:u1 ExtraDiskSpaceRequired:i8 "
        "SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUsePreviousAppDir,shUsePreviousGroup,shUpdateUninstallLogAppName,"
        "shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,shFlatComponentsList,"
        "shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUsePreviousUserInfo,"
        "shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,"
        "shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,"
        "shWizardLightButtonsUnstyled")),
      ((6, 7, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName UsePreviousAppDir UsePreviousGroup UsePreviousSetupType UsePreviousTasks "
        "UsePreviousUserInfo LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 WizardBackColorDynamicDark:i4 WizardImageOpacity:u1 "
        "WizardBackImageOpacity:u1 WizardLightControlStyling:e=wcsAll,wcsAllButButtons,wcsOnlyRequired "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s8=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUpdateUninstallLogAppName,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUninstallRestartComputer,"
        "shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,"
        "shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,shRedirectionGuard,"
        "shWizardBevelsHidden")),
      ((7, 0, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations "
        "ArchitecturesAllowed ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes "
        "SevenZipLibraryName UsePreviousAppDir UsePreviousGroup UsePreviousSetupType UsePreviousTasks "
        "UsePreviousUserInfo LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "CompiledCodeVersion:u4 MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 WizardBackColorDynamicDark:i4 WizardImageOpacity:u1 "
        "WizardBackImageOpacity:u1 WizardLightControlStyling:e=wcsAll,wcsAllButButtons,wcsOnlyRequired "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s8=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUpdateUninstallLogAppName,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUninstallRestartComputer,"
        "shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,"
        "shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,shRedirectionGuard,"
        "shWizardBevelsHidden")),
      ((7, 1, 1), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName UninstallFilesDir UninstallDisplayName "
        "UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg DefaultUserInfoSerial "
        "AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey Uninstallable "
        "CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations ArchitecturesAllowed "
        "ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes SevenZipLibraryName "
        "UsePreviousAppDir UsePreviousGroup UsePreviousSetupType UsePreviousTasks UsePreviousUserInfo "
        "LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A NumLanguageEntries:i4 "
        "NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 "
        "NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 NumFileLocationEntries:i4 "
        "NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 NumInstallDeleteEntries:i4 "
        "NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 CompiledCodeVersion:u4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 WizardBackColorDynamicDark:i4 WizardImageOpacity:u1 "
        "WizardBackImageOpacity:u1 WizardLightControlStyling:e=wcsAll,wcsAllButButtons,wcsOnlyRequired "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s8=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUpdateUninstallLogAppName,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUninstallRestartComputer,"
        "shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,"
        "shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,shRedirectionGuard,"
        "shWizardBevelsHidden")),
      ((7, 2, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName UninstallFilesDir UninstallDisplayName "
        "UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg DefaultUserInfoSerial "
        "AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey Uninstallable "
        "CloseApplicationsFilter SetupMutex ChangesEnvironment ChangesAssociations ArchitecturesAllowed "
        "ArchitecturesInstallIn64BitMode CloseApplicationsFilterExcludes SevenZipLibraryName "
        "UsePreviousAppDir UsePreviousGroup UsePreviousSetupType UsePreviousTasks UsePreviousUserInfo "
        "LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A NumLanguageEntries:i4 "
        "NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 "
        "NumTaskEntries:i4 NumDirEntries:i4 NumISSigKeyEntries:i4 NumFileEntries:i4 NumFileLocationEntries:i4 "
        "NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 NumInstallDeleteEntries:i4 "
        "NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 CompiledCodeVersion:u4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "WizardSizePercentX:i4 WizardSizePercentY:i4 WizardDarkStyle:e=wdsLight,wdsDark,wdsDynamic "
        "WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied WizardImageBackColor:i4 "
        "WizardSmallImageBackColor:i4 WizardBackColor:i4 WizardImageBackColorDynamicDark:i4 "
        "WizardSmallImageBackColorDynamicDark:i4 WizardBackColorDynamicDark:i4 WizardImageOpacity:u1 "
        "WizardBackImageOpacity:u1 WizardLightControlStyling:e=wcsAll,wcsAllButButtons,wcsOnlyRequired "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prAdmin,prLowest "
        "PrivilegesRequiredOverridesAllowed:s1=proCommandLine,proDialog "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2,cmZstd DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s8=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,"
        "shDisableFinishedPage,shUpdateUninstallLogAppName,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shDisableReadyPage,shAlwaysShowDirOnReadyPage,"
        "shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,shUninstallRestartComputer,"
        "shRestartIfNeededByRun,shShowTasksTreeLines,shAllowCancelDuringInstall,shWizardImageStretch,"
        "shAppendDefaultDirName,shAppendDefaultGroupName,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications,shAppNameHasConsts,shUsePreviousPrivileges,"
        "shUninstallLogging,shWizardModern,shWizardBorderStyled,shWizardKeepAspectRatio,shRedirectionGuard,"
        "shWizardBevelsHidden")),
    ],
    "LanguageEntry": [
      ((5, 4, 2), (
        "Name LanguageName DialogFontName TitleFontName WelcomeFontName CopyrightFontName Data:A "
        "LicenseText:A InfoBeforeText:A InfoAfterText:A LanguageID:u4 DialogFontSize:i4 TitleFontSize:i4 "
        "WelcomeFontSize:i4 CopyrightFontSize:i4 RightToLeft:u1")),
      ((6, 6, 0), (
        "Name LanguageName DialogFontName WelcomeFontName Data:A LicenseText:A InfoBeforeText:A "
        "InfoAfterText:A LanguageID:u2 DialogFontSize:i4 DialogFontBaseScaleHeight:i4 "
        "DialogFontBaseScaleWidth:i4 WelcomeFontSize:i4 RightToLeft:u1")),
    ],
    "CustomMessageEntry": [
      ((5, 4, 2), (
        "Name Value LangIndex:i4")),
    ],
    "PermissionEntry": [
      ((5, 4, 2), (
        "Permissions:A")),
    ],
    "TypeEntry": [
      ((5, 4, 2), (
        "Name Description Languages Check MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 Options:s1=toIsCustom "
        "Typ:e=ttUser,ttDefaultFull,ttDefaultCompact,ttDefaultCustom Size:i8")),
      ((6, 5, 0), (
        "Name Description Languages CheckOnce MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 Options:s1=toIsCustom "
        "Typ:e=ttUser,ttDefaultFull,ttDefaultCompact,ttDefaultCustom Size:i8")),
    ],
    "ComponentEntry": [
      ((5, 4, 2), (
        "Name Description Types Languages Check ExtraDiskSpaceRequired:i8 Level:i4 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=coFixed,coRestart,coDisableNoUninstallWarning,coExclusive,coDontInheritCheck Size:i8")),
      ((6, 5, 0), (
        "Name Description Types Languages CheckOnce ExtraDiskSpaceRequired:i8 Level:i4 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=coFixed,coRestart,coDisableNoUninstallWarning,coExclusive,coDontInheritCheck Size:i8")),
      ((6, 7, 0), (
        "Name Description Types Languages CheckOnce ExtraDiskSpaceRequired:i8 Level:u1 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=coFixed,coRestart,coDisableNoUninstallWarning,coExclusive,coDontInheritCheck Size:i8")),
    ],
    "TaskEntry": [
      ((5, 4, 2), (
        "Name Description GroupDescription Components Languages Check Level:i4 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=toExclusive,toUnchecked,toRestart,toCheckedOnce,toDontInheritCheck")),
      ((6, 7, 0), (
        "Name Description GroupDescription Components Languages Check Level:u1 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=toExclusive,toUnchecked,toRestart,toCheckedOnce,toDontInheritCheck")),
    ],
    "DirEntry": [
      ((5, 4, 2), (
        "DirName Components Tasks Languages Check AfterInstall BeforeInstall Attribs:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "PermissionsEntry:i2 "
        "Options:s1=doUninsNeverUninstall,doDeleteAfterInstall,doUninsAlwaysUninstall,doSetNTFSCompression,"
        "doUnsetNTFSCompression")),
    ],
    "FileEntry": [
      ((5, 4, 2), (
        "SourceFilename DestName InstallFontName StrongAssemblyName Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 LocationEntry:i4 Attribs:i4 ExternalSize:i8 PermissionsEntry:i2 "
        "Options:s4=foConfirmOverwrite,foUninsNeverUninstall,foRestartReplace,foDeleteAfterInstall,"
        "foRegisterServer,foRegisterTypeLib,foSharedFile,foCompareTimeStamp,foFontIsntTrueType,"
        "foSkipIfSourceDoesntExist,foOverwriteReadOnly,foOverwriteSameVersion,foCustomDestName,"
        "foOnlyIfDestFileExists,foNoRegError,foUninsRestartDelete,foOnlyIfDoesntExist,foIgnoreVersion,"
        "foPromptIfOlder,foDontCopy,foUninsRemoveReadOnly,foRecurseSubDirsExternal,"
        "foReplaceSameVersionIfContentsDiffer,foDontVerifyChecksum,foUninsNoSharedFilePrompt,foCreateAllSubDirs,"
        "fo32Bit,fo64Bit,foExternalSizePreset,foSetNTFSCompression,foUnsetNTFSCompression,foGacInstall "
        "FileType:e=ftUserFile,ftUninstExe")),
      ((6, 5, 0), (
        "SourceFilename DestName InstallFontName StrongAssemblyName Components Tasks Languages Check "
        "AfterInstall BeforeInstall Excludes DownloadISSigSource DownloadUserName DownloadPassword "
        "ExtractArchivePassword Verification.ISSigAllowedKeys:A Verification.Hash:x32 "
        "Verification.Typ:e=fvNone,fvHash,fvISSig MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 LocationEntry:i4 Attribs:i4 ExternalSize:i8 PermissionsEntry:i2 "
        "Options:s5=foConfirmOverwrite,foUninsNeverUninstall,foRestartReplace,foDeleteAfterInstall,"
        "foRegisterServer,foRegisterTypeLib,foSharedFile,foCompareTimeStamp,foFontIsntTrueType,"
        "foSkipIfSourceDoesntExist,foOverwriteReadOnly,foOverwriteSameVersion,foCustomDestName,"
        "foOnlyIfDestFileExists,foNoRegError,foUninsRestartDelete,foOnlyIfDoesntExist,foIgnoreVersion,"
        "foPromptIfOlder,foDontCopy,foUninsRemoveReadOnly,foRecurseSubDirsExternal,"
        "foReplaceSameVersionIfContentsDiffer,foDontVerifyChecksum,foUninsNoSharedFilePrompt,foCreateAllSubDirs,"
        "fo32Bit,fo64Bit,foExternalSizePreset,foSetNTFSCompression,foUnsetNTFSCompression,foGacInstall,"
        "foDownload,foExtractArchive "
        "FileType:e=ftUserFile,ftUninstExe")),
      ((6, 7, 0), (
        "SourceFilename DestName InstallFontName StrongAssemblyName Components Tasks Languages Check "
        "AfterInstall BeforeInstall Excludes DownloadISSigSource DownloadUserName DownloadPassword "
        "ExtractArchivePassword Verification.ISSigAllowedKeys:A Verification.Hash:x32 "
        "Verification.Typ:e=fvNone,fvHash,fvISSig MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 LocationEntry:i4 Attribs:i4 ExternalSize:i8 PermissionsEntry:i2 "
        "Options:s8=foConfirmOverwrite,foUninsNeverUninstall,foRestartReplace,foDeleteAfterInstall,"
        "foRegisterServer,foRegisterTypeLib,foSharedFile,foCompareTimeStamp,foFontIsntTrueType,"
        "foSkipIfSourceDoesntExist,foOverwriteReadOnly,foOverwriteSameVersion,foCustomDestName,"
        "foOnlyIfDestFileExists,foNoRegError,foUninsRestartDelete,foOnlyIfDoesntExist,foIgnoreVersion,"
        "foPromptIfOlder,foDontCopy,foUninsRemoveReadOnly,foRecurseSubDirsExternal,"
        "foReplaceSameVersionIfContentsDiffer,foDontVerifyChecksum,foUninsNoSharedFilePrompt,foCreateAllSubDirs,"
        "fo32Bit,fo64Bit,foExternalSizePreset,foSetNTFSCompression,foUnsetNTFSCompression,foGacInstall,"
        "foDownload,foExtractArchive "
        "FileType:e=ftUserFile,ftUninstExe")),
      ((7, 0, 0), (
        "SourceFilename DestName InstallFontName StrongAssemblyName Components Tasks Languages Check "
        "AfterInstall BeforeInstall Excludes DownloadISSigSource DownloadUserName DownloadPassword "
        "ExtractArchivePassword Verification.ISSigAllowedKeys:A Verification.Hash:x32 "
        "Verification.Typ:e=fvNone,fvHash,fvISSig MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 LocationEntry:i4 Attribs:i4 ExternalSize:i8 PermissionsEntry:i2 "
        "Bitness:e=ebInstallDefault,eb32Bit,eb64Bit,ebNativeBit,ebCurrentProcessBit "
        "Options:s8=foConfirmOverwrite,foUninsNeverUninstall,foRestartReplace,foDeleteAfterInstall,"
        "foRegisterServer,foRegisterTypeLib,foSharedFile,foCompareTimeStamp,foFontIsntTrueType,"
        "foSkipIfSourceDoesntExist,foOverwriteReadOnly,foOverwriteSameVersion,foCustomDestName,"
        "foOnlyIfDestFileExists,foNoRegError,foUninsRestartDelete,foOnlyIfDoesntExist,foIgnoreVersion,"
        "foPromptIfOlder,foDontCopy,foUninsRemoveReadOnly,foRecurseSubDirsExternal,"
        "foReplaceSameVersionIfContentsDiffer,foDontVerifyChecksum,foUninsNoSharedFilePrompt,foCreateAllSubDirs,"
        "foExternalSizePreset,foSetNTFSCompression,foUnsetNTFSCompression,foGacInstall,foDownload,"
        "foExtractArchive "
        "FileType:e=ftUserFile,ftUninstExe")),
    ],
    "IconEntry": [
      ((5, 4, 2), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo "
        "HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioFolderShortcut,"
        "ioExcludeFromShowInNewInstall")),
      ((5, 5, 0), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo "
        "HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioFolderShortcut,"
        "ioExcludeFromShowInNewInstall,ioPreventPinning")),
      ((6, 1, 0), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID AppUserModelToastActivatorCLSID:x16 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioFolderShortcut,"
        "ioExcludeFromShowInNewInstall,ioPreventPinning,ioHasAppUserModelToastActivatorCLSID")),
      ((6, 3, 0), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID AppUserModelToastActivatorCLSID:x16 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioExcludeFromShowInNewInstall,"
        "ioPreventPinning,ioHasAppUserModelToastActivatorCLSID")),
    ],
    "IniEntry": [
      ((5, 4, 2), (
        "Filename Section Entry Value Components Tasks Languages Check AfterInstall BeforeInstall "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=ioCreateKeyIfDoesntExist,ioUninsDeleteEntry,ioUninsDeleteEntireSection,"
        "ioUninsDeleteSectionIfEmpty,ioHasValue")),
    ],
    "RegistryEntry": [
      ((5, 4, 2), (
        "Subkey ValueName ValueData Components Tasks Languages Check AfterInstall BeforeInstall "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "RootKey:u4 PermissionsEntry:i2 "
        "Typ:e=rtNone,rtString,rtExpandString,rtDWord,rtBinary,rtMultiString,rtQWord "
        "Options:s2=roCreateValueIfDoesntExist,roUninsDeleteValue,roUninsClearValue,roUninsDeleteEntireKey,"
        "roUninsDeleteEntireKeyIfEmpty,roPreserveStringType,roDeleteKey,roDeleteValue,roNoError,roDontCreateKey,"
        "ro32Bit,ro64Bit")),
      ((7, 0, 0), (
        "Subkey ValueName ValueData Components Tasks Languages Check AfterInstall BeforeInstall "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "RootKey:u4 PermissionsEntry:i2 "
        "Typ:e=rtNone,rtString,rtExpandString,rtDWord,rtBinary,rtMultiString,rtQWord "
        "Bitness:e=ebInstallDefault,eb32Bit,eb64Bit,ebNativeBit,ebCurrentProcessBit "
        "Options:s2=roCreateValueIfDoesntExist,roUninsDeleteValue,roUninsClearValue,roUninsDeleteEntireKey,"
        "roUninsDeleteEntireKeyIfEmpty,roPreserveStringType,roDeleteKey,roDeleteValue,roNoError,roDontCreateKey")),
    ],
    "DeleteEntry": [
      ((5, 4, 2), (
        "Name Components Tasks Languages Check AfterInstall BeforeInstall MinVersion.WinVersion:u4 "
        "MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 "
        "OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "DeleteType:e=dfFiles,dfFilesAndOrSubdirs,dfDirIfEmpty")),
    ],
    "RunEntry": [
      ((5, 4, 2), (
        "Name Parameters WorkingDir RunOnceId StatusMsg Verb Description Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 ShowCmd:i4 Wait:e=rwWaitUntilTerminated,rwNoWait,rwWaitUntilIdle "
        "Options:s2=roShellExec,roSkipIfDoesntExist,roPostInstall,roUnchecked,roSkipIfSilent,roSkipIfNotSilent,"
        "roHideWizard,roRun32Bit,roRun64Bit,roRunAsOriginalUser")),
      ((6, 1, 0), (
        "Name Parameters WorkingDir RunOnceId StatusMsg Verb Description Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 ShowCmd:i4 Wait:e=rwWaitUntilTerminated,rwNoWait,rwWaitUntilIdle "
        "Options:s2=roShellExec,roSkipIfDoesntExist,roPostInstall,roUnchecked,roSkipIfSilent,roSkipIfNotSilent,"
        "roHideWizard,roRun32Bit,roRun64Bit,roRunAsOriginalUser,roDontLogParameters")),
      ((6, 3, 0), (
        "Name Parameters WorkingDir RunOnceId StatusMsg Verb Description Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 ShowCmd:i4 Wait:e=rwWaitUntilTerminated,rwNoWait,rwWaitUntilIdle "
        "Options:s2=roShellExec,roSkipIfDoesntExist,roPostInstall,roUnchecked,roSkipIfSilent,roSkipIfNotSilent,"
        "roHideWizard,roRun32Bit,roRun64Bit,roRunAsOriginalUser,roDontLogParameters,roLogOutput")),
      ((7, 0, 0), (
        "Name Parameters WorkingDir RunOnceId StatusMsg Verb Description Components Tasks Languages Check "
        "AfterInstall BeforeInstall OnLog MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 ShowCmd:i4 Wait:e=rwWaitUntilTerminated,rwNoWait,rwWaitUntilIdle "
        "Bitness:e=ebInstallDefault,eb32Bit,eb64Bit,ebNativeBit,ebCurrentProcessBit "
        "Options:s2=roShellExec,roSkipIfDoesntExist,roPostInstall,roUnchecked,roSkipIfSilent,roSkipIfNotSilent,"
        "roHideWizard,roRunAsOriginalUser,roDontLogParameters,roLogOutput")),
    ],
    "FileLocationEntry": [
      ((5, 4, 2), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA1Sum:x20 TimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foTouch,foChunkEncrypted,foChunkCompressed,foSolidBreak")),
      ((5, 5, 7), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA1Sum:x20 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foApplyTouchDateTime,foChunkEncrypted,foChunkCompressed,foSolidBreak,foSign,"
        "foSignOnce")),
      ((6, 3, 0), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA1Sum:x20 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foApplyTouchDateTime,foChunkEncrypted,foChunkCompressed,foSolidBreak "
        "Sign:e=fsNoSetting,fsYes,fsOnce,fsCheck")),
      ((6, 4, 0), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA256Sum:x32 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foApplyTouchDateTime,foChunkEncrypted,foChunkCompressed,foSolidBreak "
        "Sign:e=fsNoSetting,fsYes,fsOnce,fsCheck")),
      ((6, 4, 3), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA256Sum:x32 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s1=floVersionInfoValid,floTimeStampInUTC,floCallInstructionOptimized,floChunkEncrypted,"
        "floChunkCompressed")),
      ((6, 5, 2), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i8 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA256Sum:x32 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s1=floVersionInfoValid,floTimeStampInUTC,floCallInstructionOptimized,floChunkEncrypted,"
        "floChunkCompressed")),
      ((6, 6, 1), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i8 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA256Sum:x32 TimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s1=floVersionInfoValid,floTimeStampInUTC,floCallInstructionOptimized,floChunkEncrypted,"
        "floChunkCompressed")),
    ],
    "ISSigKeyEntry": [
      ((6, 5, 0), (
        "PublicX PublicY RuntimeID")),
    ],
}

ANSI: dict[str, Layout] = {
    "Header": [
      ((5, 4, 2), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable LicenseText:A InfoBeforeText:A InfoAfterText:A CompiledCodeText:A LeadBytes:s32 "
        "NumLanguageEntries:i4 NumCustomMessageEntries:i4 NumPermissionEntries:i4 NumTypeEntries:i4 "
        "NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 NumFileEntries:i4 "
        "NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:u4 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shShowUndisplayableLanguages,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage")),
      ((5, 5, 0), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A LeadBytes:s32 NumLanguageEntries:i4 NumCustomMessageEntries:i4 "
        "NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 "
        "NumFileEntries:i4 NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shShowUndisplayableLanguages,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive")),
      ((5, 5, 6), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A LeadBytes:s32 NumLanguageEntries:i4 NumCustomMessageEntries:i4 "
        "NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 "
        "NumFileEntries:i4 NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageBackColor:i4 PasswordHash:x20 PasswordSalt:x8 "
        "ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 UninstallLogMode:e=lmAppend,lmNew,lmOverwrite "
        "DirExistsWarning:e=ddAuto,ddNo,ddYes PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest "
        "ShowLanguageDialog:e=slYes,slNo,slAuto LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64 DisableDirPage:e=dpAuto,dpNo,dpYes "
        "DisableProgramGroupPage:e=dpAuto,dpNo,dpYes UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shShowUndisplayableLanguages,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,shAllowNetworkDrive")),
      ((5, 5, 7), (
        "AppName AppVerName AppId AppCopyright AppPublisher AppPublisherURL AppSupportPhone AppSupportURL "
        "AppUpdatesURL AppVersion DefaultDirName DefaultGroupName BaseFilename UninstallFilesDir "
        "UninstallDisplayName UninstallDisplayIcon AppMutex DefaultUserInfoName DefaultUserInfoOrg "
        "DefaultUserInfoSerial AppReadmeFile AppContact AppComments AppModifyPath CreateUninstallRegKey "
        "Uninstallable CloseApplicationsFilter SetupMutex LicenseText:A InfoBeforeText:A InfoAfterText:A "
        "CompiledCodeText:A LeadBytes:s32 NumLanguageEntries:i4 NumCustomMessageEntries:i4 "
        "NumPermissionEntries:i4 NumTypeEntries:i4 NumComponentEntries:i4 NumTaskEntries:i4 NumDirEntries:i4 "
        "NumFileEntries:i4 NumFileLocationEntries:i4 NumIconEntries:i4 NumIniEntries:i4 NumRegistryEntries:i4 "
        "NumInstallDeleteEntries:i4 NumUninstallDeleteEntries:i4 NumRunEntries:i4 NumUninstallRunEntries:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "BackColor:i4 BackColor2:i4 WizardImageAlphaFormat:e=afIgnored,afDefined,afPremultiplied "
        "PasswordHash:x20 PasswordSalt:x8 ExtraDiskSpaceRequired:i8 SlicesPerDisk:i4 "
        "UninstallLogMode:e=lmAppend,lmNew,lmOverwrite DirExistsWarning:e=ddAuto,ddNo,ddYes "
        "PrivilegesRequired:e=prNone,prPowerUser,prAdmin,prLowest ShowLanguageDialog:e=slYes,slNo,slAuto "
        "LanguageDetectionMethod:e=ldUILanguage,ldLocale,ldNone "
        "CompressMethod:e=cmStored,cmZip,cmBzip,cmLZMA,cmLZMA2 "
        "ArchitecturesAllowed:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "ArchitecturesInstallIn64BitMode:s1=paUnknown,paX86,paX64,paIA64,paARM64 "
        "DisableDirPage:e=dpAuto,dpNo,dpYes DisableProgramGroupPage:e=dpAuto,dpNo,dpYes "
        "UninstallDisplaySize:i8 "
        "Options:s6=shDisableStartupPrompt,shCreateAppDir,shAllowNoIcons,shAlwaysRestart,"
        "shAlwaysUsePersonalGroup,shWindowVisible,shWindowShowCaption,shWindowResizable,shWindowStartMaximized,"
        "shEnableDirDoesntExistWarning,shPassword,shAllowRootDirectory,shDisableFinishedPage,"
        "shChangesAssociations,shUsePreviousAppDir,shBackColorHorizontal,shUsePreviousGroup,"
        "shUpdateUninstallLogAppName,shUsePreviousSetupType,shDisableReadyMemo,shAlwaysShowComponentsList,"
        "shFlatComponentsList,shShowComponentSizes,shUsePreviousTasks,shDisableReadyPage,"
        "shAlwaysShowDirOnReadyPage,shAlwaysShowGroupOnReadyPage,shAllowUNCPath,shUserInfoPage,"
        "shUsePreviousUserInfo,shUninstallRestartComputer,shRestartIfNeededByRun,shShowTasksTreeLines,"
        "shAllowCancelDuringInstall,shWizardImageStretch,shAppendDefaultDirName,shAppendDefaultGroupName,"
        "shEncryptionUsed,shChangesEnvironment,shShowUndisplayableLanguages,shSetupLogging,shSignedUninstaller,"
        "shUsePreviousLanguage,shDisableWelcomePage,shCloseApplications,shRestartApplications,"
        "shAllowNetworkDrive,shForceCloseApplications")),
    ],
    "LanguageEntry": [
      ((5, 4, 2), (
        "Name LanguageName DialogFontName TitleFontName WelcomeFontName CopyrightFontName Data:A "
        "LicenseText:A InfoBeforeText:A InfoAfterText:A LanguageID:u4 LanguageCodePage:u4 DialogFontSize:i4 "
        "TitleFontSize:i4 WelcomeFontSize:i4 CopyrightFontSize:i4 RightToLeft:u1")),
    ],
    "CustomMessageEntry": [
      ((5, 4, 2), (
        "Name Value LangIndex:i4")),
    ],
    "PermissionEntry": [
      ((5, 4, 2), (
        "Permissions:A")),
    ],
    "TypeEntry": [
      ((5, 4, 2), (
        "Name Description Languages Check MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 Options:s1=toIsCustom "
        "Typ:e=ttUser,ttDefaultFull,ttDefaultCompact,ttDefaultCustom Size:i8")),
    ],
    "ComponentEntry": [
      ((5, 4, 2), (
        "Name Description Types Languages Check ExtraDiskSpaceRequired:i8 Level:i4 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=coFixed,coRestart,coDisableNoUninstallWarning,coExclusive,coDontInheritCheck Size:i8")),
    ],
    "TaskEntry": [
      ((5, 4, 2), (
        "Name Description GroupDescription Components Languages Check Level:i4 Used:u1 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=toExclusive,toUnchecked,toRestart,toCheckedOnce,toDontInheritCheck")),
    ],
    "DirEntry": [
      ((5, 4, 2), (
        "DirName Components Tasks Languages Check AfterInstall BeforeInstall Attribs:i4 "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "PermissionsEntry:i2 "
        "Options:s1=doUninsNeverUninstall,doDeleteAfterInstall,doUninsAlwaysUninstall,doSetNTFSCompression,"
        "doUnsetNTFSCompression")),
    ],
    "FileEntry": [
      ((5, 4, 2), (
        "SourceFilename DestName InstallFontName StrongAssemblyName Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 LocationEntry:i4 Attribs:i4 ExternalSize:i8 PermissionsEntry:i2 "
        "Options:s4=foConfirmOverwrite,foUninsNeverUninstall,foRestartReplace,foDeleteAfterInstall,"
        "foRegisterServer,foRegisterTypeLib,foSharedFile,foCompareTimeStamp,foFontIsntTrueType,"
        "foSkipIfSourceDoesntExist,foOverwriteReadOnly,foOverwriteSameVersion,foCustomDestName,"
        "foOnlyIfDestFileExists,foNoRegError,foUninsRestartDelete,foOnlyIfDoesntExist,foIgnoreVersion,"
        "foPromptIfOlder,foDontCopy,foUninsRemoveReadOnly,foRecurseSubDirsExternal,"
        "foReplaceSameVersionIfContentsDiffer,foDontVerifyChecksum,foUninsNoSharedFilePrompt,foCreateAllSubDirs,"
        "fo32Bit,fo64Bit,foExternalSizePreset,foSetNTFSCompression,foUnsetNTFSCompression,foGacInstall "
        "FileType:e=ftUserFile,ftUninstExe")),
    ],
    "IconEntry": [
      ((5, 4, 2), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo "
        "HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioFolderShortcut,"
        "ioExcludeFromShowInNewInstall")),
      ((5, 5, 0), (
        "IconName Filename Parameters WorkingDir IconFilename Comment Components Tasks Languages Check "
        "AfterInstall BeforeInstall AppUserModelID MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 IconIndex:i4 ShowCmd:i4 CloseOnExit:e=icNoSetting,icYes,icNo "
        "HotKey:u2 "
        "Options:s1=ioUninsNeverUninstall,ioCreateOnlyIfFileExists,ioUseAppPaths,ioFolderShortcut,"
        "ioExcludeFromShowInNewInstall,ioPreventPinning")),
    ],
    "IniEntry": [
      ((5, 4, 2), (
        "Filename Section Entry Value Components Tasks Languages Check AfterInstall BeforeInstall "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "Options:s1=ioCreateKeyIfDoesntExist,ioUninsDeleteEntry,ioUninsDeleteEntireSection,"
        "ioUninsDeleteSectionIfEmpty,ioHasValue")),
    ],
    "RegistryEntry": [
      ((5, 4, 2), (
        "Subkey ValueName ValueData Components Tasks Languages Check AfterInstall BeforeInstall "
        "MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 "
        "OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "RootKey:u4 PermissionsEntry:i2 "
        "Typ:e=rtNone,rtString,rtExpandString,rtDWord,rtBinary,rtMultiString,rtQWord "
        "Options:s2=roCreateValueIfDoesntExist,roUninsDeleteValue,roUninsClearValue,roUninsDeleteEntireKey,"
        "roUninsDeleteEntireKeyIfEmpty,roPreserveStringType,roDeleteKey,roDeleteValue,roNoError,roDontCreateKey,"
        "ro32Bit,ro64Bit")),
    ],
    "DeleteEntry": [
      ((5, 4, 2), (
        "Name Components Tasks Languages Check AfterInstall BeforeInstall MinVersion.WinVersion:u4 "
        "MinVersion.NTVersion:u4 MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 "
        "OnlyBelowVersion.NTVersion:u4 OnlyBelowVersion.NTServicePack:u2 "
        "DeleteType:e=dfFiles,dfFilesAndOrSubdirs,dfDirIfEmpty")),
    ],
    "RunEntry": [
      ((5, 4, 2), (
        "Name Parameters WorkingDir RunOnceId StatusMsg Verb Description Components Tasks Languages Check "
        "AfterInstall BeforeInstall MinVersion.WinVersion:u4 MinVersion.NTVersion:u4 "
        "MinVersion.NTServicePack:u2 OnlyBelowVersion.WinVersion:u4 OnlyBelowVersion.NTVersion:u4 "
        "OnlyBelowVersion.NTServicePack:u2 ShowCmd:i4 Wait:e=rwWaitUntilTerminated,rwNoWait,rwWaitUntilIdle "
        "Options:s2=roShellExec,roSkipIfDoesntExist,roPostInstall,roUnchecked,roSkipIfSilent,roSkipIfNotSilent,"
        "roHideWizard,roRun32Bit,roRun64Bit,roRunAsOriginalUser")),
    ],
    "FileLocationEntry": [
      ((5, 4, 2), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA1Sum:x20 TimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foTouch,foChunkEncrypted,foChunkCompressed,foSolidBreak")),
      ((5, 5, 7), (
        "FirstSlice:i4 LastSlice:i4 StartOffset:i4 ChunkSuboffset:i8 OriginalSize:i8 ChunkCompressedSize:i8 "
        "SHA1Sum:x20 SourceTimeStamp:u8 FileVersionMS:u4 FileVersionLS:u4 "
        "Flags:s2=foVersionInfoValid,foVersionInfoNotValid,foTimeStampInUTC,foIsUninstExe,"
        "foCallInstructionOptimized,foApplyTouchDateTime,foChunkEncrypted,foChunkCompressed,foSolidBreak,foSign,"
        "foSignOnce")),
    ],
}
