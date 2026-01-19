import pyodbc
import pandas as pd
import os
import json
import datetime
import time
from datetime import timedelta
import logging
from logging.handlers import RotatingFileHandler
import shutil

class ConfigFile(Exception):
    pass
class ShapeError(Exception):
    pass
class DBError(Exception):
    pass

def connect_to_informix(conn_str,slogger):
    try:
        conn = pyodbc.connect(conn_str) 
        slogger.info (f"Connected to Database")
        return conn
    except pyodbc.Error as e:
        slogger.error(f"Error connecting to database when using {conn_str}: {e}")
        return None

def execute_query(conn, query):
    cursor = conn.cursor()
    cursor.execute(query)
    data = cursor.fetchall()
    column_names = [column[0] for column in cursor.description]
    cursor.close()
    
    rows = []
    for row in data:
       row_dict = dict(zip(column_names, row))
       rows.append(row_dict)
    df_table = pd.DataFrame(rows)

    return df_table

def write_to_file(file_path, data):
    """Writes data to a file, creating a backup if the file size reaches 3 MB.

    Args:
        file_path (str): The path to the file.
        data (str): The data to write to the file.
    """

    file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0

    if file_size >= 3 * 1024 * 1024:
        # Create a backup file
        backup_file = file_path + '.bak'
        shutil.move(file_path, backup_file)
        file_size = 0

    with open(file_path, 'a') as f:
        f.write(data)

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

try:
    logger = setup_logger("./newlog_cms.log")
    config_filen = "./newlog_cms.json"

    conn_dsn = ('DSN=CMSDB;')

    if os.path.isfile(config_filen):
        with open(config_filen, 'r') as f:
            config = json.load(f)
            file_curr_feat = config['files']['file_curr_feat']
            file_chg_feat = config['files']['file_chg_feat']
            feat_labels = config['lfeatures']
    else:
        #logger.error ("Can't continue")
        raise ConfigFile ()

    conn_db = connect_to_informix(conn_dsn,logger)

    if conn_db == None:
        raise DBError
    
    #df_user = pd.read_csv('./file_users.txt')
    #df_feat = pd.read_csv('./file_feat.txt')    

    qry_users = "select * from users"
    qry_features = "select * from features"

    df_user = execute_query (conn_db,qry_users)
    df_feat = execute_query (conn_db,qry_features)
    
    conn_db.close()

    df_user = df_user[['uid','l_name','ldap_auth']]

    df_cms = df_user.merge(df_feat, on='uid').sort_index()

    logger.info (f"Results size df_user: {df_user.shape}, df_feat: {df_feat.shape}, df_cms: {df_cms.shape}")
                 
    if os.path.isfile(file_curr_feat):
        logger.info ("Reading current features file")
        df_current = pd.read_csv(file_curr_feat)
    else:
        logger.info ("Can't find current features file, we will create a new one ")
        df_current = df_cms.copy (deep=True)

    df_missing = df_cms[~df_cms['uid'].isin(df_current['uid'])]

    if (len(df_missing) > 0) :  #New in CMS so we add it to what we had before
        logger.info (f"New records in CMS {len(df_missing)}, so we add them to our previous data")
        # Get the permission columns from df_current (excluding 'uid' and 'l_name')
        permission_columns = [col for col in df_current.columns if col not in ['uid', 'l_name']]
        # Add 'n' values for permission columns to df_missing
        for col in permission_columns:
            df_missing.loc[:, col] = 'n'  # Corrected line

        df_current = pd.concat([df_current, df_missing], ignore_index=True)


    mask = df_current['uid'].isin(df_cms['uid']) #Not longer in CMS
    logger.info (f"{len(df_cms) - len(mask)} Records deleted in CMS according to our previous data")
    df_current = df_current[mask]
    logger.info (f"Shapes: {df_current.shape} {df_cms.shape}")

    if df_current.shape == df_cms.shape :
        df_cms = df_cms.sort_values(by='uid').reset_index(drop=True)
        df_current = df_current.sort_values(by='uid').reset_index(drop=True)
        diff_df = df_current.compare(df_cms,keep_equal=False)
        diff_df.fillna(value='f', inplace=True)
    else:
        raise ShapeError ()
    
    logger.info (f"Results size of df_missing: {len(df_missing)}, df_current: {len(df_current)}, diff_df: {len(diff_df)}")     

    logger.info ("Writing current feature status for next reading")
    df_cms.to_csv(file_curr_feat,index=False) #Save information for next reading

    if os.path.isfile(file_chg_feat):
        with open(file_chg_feat, 'r') as f:
            lines = f.readlines()
            last_line = lines[-1]
        last_time = last_line.split(sep=',')[1].strip()
        last_datetime = datetime.datetime.strptime(last_time,"%a %b %d %H:%M:%S %Y")
        last_datetime = last_datetime + timedelta(seconds=1)
    else:
        last_datetime = datetime.datetime.now()
        last_datetime = last_datetime - timedelta(seconds=300)

    last_time_string = last_datetime.strftime("%a %b %d %H:%M:%S %Y")
    now = datetime.datetime.now() 
    # Format the datetime as a string
    datetime_string = now.strftime("%a %b %d %H:%M:%S %Y")

    if len(diff_df) <= 0:
        logger.info ("No new changes since last iteraction")
        # let's not write anything when no changes - write_to_file(file_chg_feat,f"{last_time_string},{datetime_string},empty_changes\n") 
    else:
        logger.info (f"Procesing {len(diff_df)} new changes since last iteraction")

    # Iterating over rows
    for index, row in diff_df.iterrows():
        s_values = ''
        s_uid = df_cms.iloc[index]['l_name'].strip()
        s_values = s_values + f"Usuario Afectado {s_uid}, " 
        s_value_row = s_values 
        s_perm_per_row = ''
        list_of_cols = {}
        s_enable_user = ''
        for column in diff_df.columns:
            if (row[column[0]][column[1]] != 'f'):
                if column[0] == 'ldap_auth' :
                    label_permission = 'Enable' if row[column[0]][column[1]] == 'y' else 'Disable'
                    s_enable_user = s_value_row + f"{label_permission} User, " 
                    write_to_file(file_chg_feat,f"{last_time_string},{datetime_string},{s_enable_user}\n")
                else:
                    s_perm = column[0][:column[0].index('_')]
                    s_type = 'Read' if column[0][column[0].index('_') + 1:] == 'r' else 'Write'
                    s_perm = feat_labels[s_perm] + ' ' + s_type

                    label_permission = 'Grant' if row[column[0]][column[1]] == 'y' else 'Deny'
                    
                    if column[0] not in list_of_cols: # each column has a pair of values that we want to have in just 1
                        s_values = s_values + f"Update User {s_perm} Last Value {label_permission}| " 
                        s_perm_per_row = s_value_row + f"Update User {s_perm} Last Value {label_permission}, " 
                        list_of_cols[column[0]] = True
                    else :
                        s_values = s_values + f"Update User {s_perm} New Value {label_permission}| " 
                        s_perm_per_row = s_perm_per_row + f"Update User {s_perm} New Value {label_permission} "
                        write_to_file(file_chg_feat,f"{last_time_string},{datetime_string},{s_perm_per_row}\n")


        #if s_values != '':      #String has been formatted with all changes
        #    write_to_file(file_chg_feat,f"{last_time_string},{datetime_string},{s_values}\n") 

except ConfigFile as e:
    logger.error ("Can't continue without config file, create Config File or --Contact Support")

except ShapeError as e:
    logger.error ("Shapes for CMS and previous data not compatible, --Contact Support")

except DBError as e:
    logger.error ("Error when connecting to Database, --Contact Support")

except Exception as e:
    logger.error(f"{e} --Contact Support",exc_info=True)
    
finally:
    logger.info (f"Iteraction ended")
    # Remove the file handler to close the log file
    handlers = logger.handlers[:] 
    for handler in handlers:
        logger.removeHandler(handler)
        handler.close() 
