; NSIS installer hooks for NetGuard Windows Service registration
!macro NSIS_HOOK_PREINSTALL
  ; 覆盖升级或从便携版切换安装前，先停止旧服务并清理所有残留便携态 netguardd.exe，释放文件与命名管道占用
  ExecWait '"sc.exe" stop NetGuardService'
  ExecWait '"taskkill.exe" /F /IM netguardd.exe'
  Sleep 1200
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ExecWait '"$INSTDIR\netguardd.exe" service install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ExecWait '"$INSTDIR\netguard-ctl.exe" disable --emergency'
  ExecWait '"$INSTDIR\netguardd.exe" service uninstall'
  ExecWait '"taskkill.exe" /F /IM netguardd.exe'
  Sleep 1200
!macroend
