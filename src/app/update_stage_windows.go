//go:build windows

package app

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openStagedUpdateDirectory(path, expectedOwner string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errors.New("staged update directory path is invalid")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, errors.New("staged update directory cannot be opened safely")
	}
	directory := os.NewFile(uintptr(handle), "staged-update-directory")
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = directory.Close()
		return nil, errors.New("staged update directory metadata cannot be read")
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = directory.Close()
		return nil, errors.New("staged update directory is not a regular directory")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = directory.Close()
		return nil, errors.New("staged update directory owner cannot be read")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || owner.String() != expectedOwner {
		_ = directory.Close()
		return nil, errors.New("staged update directory owner is invalid")
	}
	return directory, nil
}

func openStagedUpdateFile(directory *os.File, name, expectedOwner string, maximum int64) (*os.File, error) {
	if directory == nil || (name != "dict.new" && name != "dict.new.version" && !validUpdateAttemptName(name)) {
		return nil, errors.New("staged update file name is invalid")
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, errors.New("staged update file name is invalid")
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(directory.Fd()),
		ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&handle, windows.GENERIC_READ|windows.READ_CONTROL, &attributes, &status, nil, 0,
		windows.FILE_SHARE_READ, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return nil, errors.New("staged update file cannot be opened safely")
	}
	file := os.NewFile(uintptr(handle), "staged-update")
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = file.Close()
		return nil, errors.New("staged update file metadata cannot be read")
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = file.Close()
		return nil, errors.New("staged update file is not a regular file")
	}
	size := int64(information.FileSizeHigh)<<32 | int64(information.FileSizeLow)
	if size < 0 || size > maximum {
		_ = file.Close()
		return nil, errors.New("staged update file size is invalid")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = file.Close()
		return nil, errors.New("staged update owner cannot be read")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || (expectedOwner != "" && owner.String() != expectedOwner) {
		_ = file.Close()
		return nil, errors.New("staged update file owner is invalid")
	}
	return file, nil
}

func createStagedUpdateFile(directory *os.File, name string, contents []byte, owner string) error {
	if directory == nil || !validUpdateAttemptName(name) {
		return errors.New("staged update file name is invalid")
	}
	ownerSID, err := windows.StringToSid(owner)
	if err != nil {
		return errors.New("staged update owner SID is invalid")
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return errors.New("staged update file name is invalid")
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(directory.Fd()),
		ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&handle, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_OWNER|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
		windows.FILE_SHARE_READ, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return errors.New("staged update file cannot be created safely")
	}
	file := os.NewFile(uintptr(handle), "staged-update-marker")
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ownerSID, nil, nil, nil); err != nil {
		_ = file.Close()
		return errors.New("staged update file owner cannot be set")
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return errors.New("staged update file cannot be written")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errors.New("staged update file cannot be synchronized")
	}
	if err := file.Close(); err != nil {
		return errors.New("staged update file cannot be closed")
	}
	return nil
}

func setStagedUpdateFileOwner(directory *os.File, name, owner string) error {
	if directory == nil || !validUpdateAttemptName(name) {
		return errors.New("staged update file name is invalid")
	}
	ownerSID, err := windows.StringToSid(owner)
	if err != nil {
		return errors.New("staged update owner SID is invalid")
	}
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return errors.New("staged update file name is invalid")
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(directory.Fd()),
		ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&handle, windows.READ_CONTROL|windows.WRITE_OWNER|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return errors.New("staged update file cannot be opened for ownership change")
	}
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil || information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(handle)
		return errors.New("staged update file is not a regular file")
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ownerSID, nil, nil, nil); err != nil {
		_ = windows.CloseHandle(handle)
		return errors.New("staged update file owner cannot be set")
	}
	if err := windows.CloseHandle(handle); err != nil {
		return errors.New("staged update file handle cannot be closed")
	}
	return nil
}

func removeStagedUpdateEntries(directory *os.File, names ...string) error {
	if directory == nil {
		return errors.New("staged update directory is unavailable")
	}
	for _, name := range names {
		if name != "dict.new" && name != "dict.new.sha256" && name != "dict.new.version" && !validUpdateAttemptName(name) {
			return errors.New("staged update file name is invalid")
		}
		ntName, err := windows.NewNTUnicodeString(name)
		if err != nil {
			return errors.New("staged update file name is invalid")
		}
		attributes := windows.OBJECT_ATTRIBUTES{
			Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(directory.Fd()),
			ObjectName: ntName, Attributes: windows.OBJ_CASE_INSENSITIVE,
		}
		var handle windows.Handle
		var status windows.IO_STATUS_BLOCK
		if err := windows.NtCreateFile(&handle, windows.DELETE|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
			windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
			if status, ok := err.(windows.NTStatus); ok && status == windows.STATUS_OBJECT_NAME_NOT_FOUND {
				continue
			}
			return errors.New("staged update file cleanup failed")
		}
		remove := []byte{1}
		setErr := windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &remove[0], uint32(len(remove)))
		closeErr := windows.CloseHandle(handle)
		if setErr != nil || closeErr != nil {
			return errors.New("staged update file cleanup failed")
		}
	}
	return nil
}

func currentStagedUpdateOwner() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return ""
	}
	return user.User.Sid.String()
}

func serviceStagedUpdateOwner() (string, error) {
	return "", errors.New("Windows startup does not apply staged server updates")
}
