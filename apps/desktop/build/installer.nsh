!macro customInstall
  System::Call 'Kernel32::SetEnvironmentVariable(t "AW_CLI_DIR", t "$INSTDIR\resources\bin")'
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d=$$env:AW_CLI_DIR; if($$d -and (Test-Path $$d)){ $$n=$$d.Trim().TrimEnd('\'); $$p=[Environment]::GetEnvironmentVariable('Path','User'); $$items=@(); if($$p){ $$items=$$p -split ';' | Where-Object { $$_ -and ($$_.Trim().TrimEnd('\') -ine $$n) } }; $$items+=$$d; [Environment]::SetEnvironmentVariable('Path',($$items -join ';'),'User') }"`
!macroend

!macro customUnInstall
  System::Call 'Kernel32::SetEnvironmentVariable(t "AW_CLI_DIR", t "$INSTDIR\resources\bin")'
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d=$$env:AW_CLI_DIR; if($$d){ $$n=$$d.Trim().TrimEnd('\'); $$p=[Environment]::GetEnvironmentVariable('Path','User'); if($$p){ $$items=$$p -split ';' | Where-Object { $$_ -and ($$_.Trim().TrimEnd('\') -ine $$n) }; [Environment]::SetEnvironmentVariable('Path',($$items -join ';'),'User') } }"`
!macroend
