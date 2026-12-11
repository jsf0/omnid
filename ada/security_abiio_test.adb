with Ada.Command_Line;
with Ada.Text_IO;
with Interfaces.C;
with Omnid.Abiio;
with Omnid.Csys;
with Omnid.Sys;

procedure Security_Abiio_Test is
   package Abiio renames Omnid.Abiio;
   package Csys renames Omnid.Csys;
   package IC renames Interfaces.C;
   package Sys renames Omnid.Sys;
   use type Abiio.Io_Status;
   use type Csys.Open_Flags_T;
   use type IC.int;
   use type Sys.Read_Kind;
   Path : constant String := Ada.Command_Line.Argument (1);
   Large_Path : constant String := Ada.Command_Line.Argument (2);
   Failures : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if Condition then
         Ada.Text_IO.Put_Line ("PASS " & Name);
      else
         Ada.Text_IO.Put_Line ("FAIL " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   Fd : IC.int;
begin
   Fd := Csys.C_Open
     (IC.To_C (Path),
      Csys.O_Wronly or Csys.O_Creat or Csys.O_Excl, 8#600#);
   Check (Fd >= 0, "abiio fixture create");
   if Fd < 0 then
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;
   Check (Abiio.Write_All (Fd, "abcdef"), "abiio write all");
   Check (Abiio.Write_Byte (Fd, ASCII.LF), "abiio write byte");
   Csys.C_Close (Fd);

   declare
      R7 : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Path, 7);
      R6 : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Path, 6);
      RR : constant Sys.Read_Result := Sys.Read_All_Utf8_Capped (Path, 65536);
   begin
      Check (R7.Kind = Sys.Read_Ok, "abiio cap exact size accepted");
      Check (R6.Kind = Sys.Read_Too_Big, "abiio over-cap rejected");
      Check (RR.Kind = Sys.Read_Ok, "abiio resolver default cap control");
   end;

   declare
      Large : constant Sys.Read_Result := Sys.Read_Regfile (Large_Path);
   begin
      Check (Large.Kind = Sys.Read_Too_Big,
             "abiio default 16MiB safety cap rejects large file");
   end;

   Fd := Csys.C_Open (IC.To_C (Path), Csys.O_Rdonly, 0);
   Check (Fd >= 0, "abiio fixture reopen");
   declare
      Buf : String (1 .. 8) := (others => '?');
      Bad : constant Abiio.Chunk_Result := Abiio.Read_Chunk (Fd, Buf, 9);
   begin
      Check (Bad.Kind = Abiio.Io_Bad_Request and then Bad.Count = 0,
             "abiio invalid read rejected before C");
      declare
         A : constant Abiio.Chunk_Result := Abiio.Read_Chunk (Fd, Buf, 4);
      begin
         Check (A.Kind = Abiio.Io_Ok and then A.Count = 4
                and then Buf (1 .. 4) = "abcd",
                "abiio first valid chunk");
      end;
      declare
         B : constant Abiio.Chunk_Result := Abiio.Read_Chunk (Fd, Buf, 4);
      begin
         Check (B.Kind = Abiio.Io_Ok and then B.Count = 3
                and then Buf (1 .. 3) = "ef" & ASCII.LF,
                "abiio short final chunk");
      end;
      declare
         Z : constant Abiio.Chunk_Result := Abiio.Read_Chunk (Fd, Buf, 4);
      begin
         Check (Z.Kind = Abiio.Io_Ok and then Z.Count = 0,
                "abiio eof count");
      end;
   end;
   Csys.C_Close (Fd);

   for I in 1 .. 20 loop
      declare
         R : constant Sys.Read_Result := Sys.Read_Regfile_Capped (Path, 6);
      begin
         if R.Kind /= Sys.Read_Too_Big then
            Check (False, "abiio repeated over-cap cleanup");
         end if;
      end;
   end loop;
   Check (True, "abiio repeated over-cap cleanup");

   declare
      Kq : constant IC.int := Csys.C_Kqueue;
      Evs : Abiio.Kevent_Array;
      Ts  : aliased Csys.Timespec_T := (Sec => 0, Nsec => 0);
   begin
      Check (Kq >= 0, "abiio kqueue control");
      declare
         R : constant Abiio.Chunk_Result :=
           Abiio.Kevent_Read (Kq, Evs, 5, Ts'Access);
      begin
         Check (R.Kind = Abiio.Io_Bad_Request and then R.Count = 0,
                "abiio kqueue capacity rejected before C");
      end;
      if Kq >= 0 then
         Csys.C_Close (Kq);
      end if;
   end;

   if Failures = 0 then
      Ada.Text_IO.Put_Line ("SECURITY-ABIIO-GREEN");
   else
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Security_Abiio_Test;
